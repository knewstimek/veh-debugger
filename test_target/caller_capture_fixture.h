#pragma once
// Host-only synthetic provider; does not qualify real hit-time collection.
#include "caller_capture_protocol.h"
#include <algorithm>
namespace callerfixture {
namespace cc=veh::callercapture;
// Version 2 only: several captures, kernel scope, reads while active.
class CaptureV2 {
    static constexpr uint32_t kCaptures=3;
    struct Entry {uint64_t id;cc::v2::StartRequest config;cc::StopReason reason;};
    std::wstring mode;
    std::vector<Entry> entries;
    uint64_t nextId=9007199254740993ULL;
    template<class T> static bool take(const std::vector<unsigned char>& bytes,T& out) {
        if(bytes.size()!=sizeof(out))return false;
        std::memcpy(&out,bytes.data(),sizeof(out));return true;
    }
    bool query(HANDLE pipe,uint32_t command) {
        cc::v2::QueryResponse q{};q.status=veh::IpcStatus::Ok;q.version=cc::v2::kVersion;
        q.features=cc::v2::kFeatures;q.maxStackBytes=4096;q.maxRecords=65536;q.maxBufferBytes=cc::kMaxBufferBytes;
        q.maxPageBytes=65536;q.maxFilters=8;q.clock=cc::Clock::MonotonicNs;q.clockFrequency=1000000000;
        q.maxCaptures=kCaptures;
        for(const auto& e:entries)q.traceIds[q.captureCount++]=e.id;
        if(mode==L"cc2-no-kernel")q.features&=~(cc::v2::KernelScope|cc::v2::PageLimit);
        if(mode==L"cc2-bad-ids")++q.captureCount;
        strcpy_s(q.provider,"synthetic-entry");strcpy_s(q.reason,"host fixture only");
        return send(pipe,command,&q,sizeof(q));
    }
public:
    explicit CaptureV2(const std::wstring& value):mode(value){}
    bool handle(HANDLE pipe,uint32_t command,const std::vector<unsigned char>& bytes) {
        const auto op=static_cast<veh::IpcCommand>(command);
        uint32_t version=0;if(bytes.size()>=4)std::memcpy(&version,bytes.data(),4);
        if(version!=cc::v2::kVersion)return reply(pipe,command,veh::IpcStatus::Unsupported);
        if(op==veh::IpcCommand::QueryCallerCapture)return query(pipe,command);
        uint64_t trace=0,cursor=0;uint32_t maximum=0,maxBytes=65536;
        if(op==veh::IpcCommand::StartCallerCapture) {
            cc::v2::StartRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            if(entries.size()==kCaptures) {
                const auto stopped=std::find_if(entries.begin(),entries.end(),[](const Entry& e){return e.reason!=cc::StopReason::Active;});
                if(stopped==entries.end())return reply(pipe,command,veh::IpcStatus::LimitReached);
                entries.erase(stopped);
            }
            trace=++nextId;entries.push_back({trace,r,cc::StopReason::Active});
        } else if(op==veh::IpcCommand::StopCallerCapture) {
            cc::StopRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            trace=r.traceId;
        } else {
            cc::ReadRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            trace=r.traceId;cursor=r.cursor;maximum=r.maxRecords;maxBytes=r.maxBytes;
        }
        const auto entry=std::find_if(entries.begin(),entries.end(),[&](const Entry& e){return e.id==trace;});
        if(entry==entries.end())return reply(pipe,command,veh::IpcStatus::NotFound);
        if(op==veh::IpcCommand::StopCallerCapture&&entry->reason==cc::StopReason::Active)
            entry->reason=mode==L"cc2-page-passes"||mode==L"cc2-bad-reason"?cc::StopReason::PagePasses:
                mode==L"cc2-page-lost"?cc::StopReason::PageLost:mode==L"cc2-exited"?cc::StopReason::TargetExited:cc::StopReason::User;
        const bool kernel=entry->config.scope==cc::v2::Scope::Kernel;
        cc::v2::Response h{};h.status=veh::IpcStatus::Ok;h.version=cc::v2::kVersion;h.traceId=trace;h.config=entry->config;
        h.stopReason=entry->reason;h.flags=entry->reason==cc::StopReason::Active?cc::Active:0;
        if(entry->reason==cc::StopReason::PageLost)h.flags|=cc::Incomplete;
        h.totalRecords=h.matchedHits=3;h.pagePasses=mode==L"cc2-page-passes"?entry->config.maxPagePasses:5000;
        h.clock=cc::Clock::MonotonicNs;h.clockFrequency=1000000000;h.startTimestamp=9007199254741000ULL;h.startUtcNs=1790000000000000001ULL;
        if(cursor>h.totalRecords)return reply(pipe,command,veh::IpcStatus::InvalidArgs);
        h.cursor=cursor;
        std::vector<unsigned char> payload;
        while(h.count<maximum&&cursor+h.count<h.totalRecords) {
            cc::v2::Record r{};r.sequence=cursor+h.count+1;r.timestamp=h.startTimestamp+r.sequence;
            r.flags=cc::CallerValid|cc::TimestampValid|(kernel&&mode!=L"cc2-bad-mode"?cc::v2::KernelMode:0u);
            // 1: a known thread, 2: an unknown one, 3: the idle thread (kernel only).
            if(r.sequence!=2) {
                r.flags|=cc::v2::ThreadValid;r.threadObject=0xFFFFA00000001080ULL;
                r.pid=!kernel?424242:r.sequence==1?4:0;r.tid=!kernel?77:r.sequence==1?8:0;
                if(mode==L"cc2-bad-pid")r.pid=5;
            }
            r.pageTable=0x1AD000;r.cpu=1;r.addressBits=64;r.validRegisters=cc::kRegisterMask;
            r.functionAddress=entry->config.address;r.callerAddress=kernel?0xFFFFF80000002000ULL:0x2000;
            r.registers[cc::Rip]=r.functionAddress;r.registers[cc::Rsp]=kernel?0xFFFFA00000003000ULL:0x3000;
            r.stackRequested=r.stackCaptured=entry->config.stackBytes;
            r.stackStatus=r.stackRequested?cc::StackStatus::Complete:cc::StackStatus::NotRequested;
            r.recordBytes=sizeof(r)+r.stackCaptured;
            if(sizeof(h)+payload.size()+r.recordBytes>maxBytes)break;
            const auto* head=reinterpret_cast<const unsigned char*>(&r);
            payload.insert(payload.end(),head,head+sizeof(r));payload.resize(payload.size()+r.stackCaptured,0x5A);
            ++h.count;
        }
        h.nextCursor=cursor+h.count;h.payloadBytes=static_cast<uint32_t>(payload.size());
        std::vector<unsigned char> result(sizeof(h));std::memcpy(result.data(),&h,sizeof(h));
        result.insert(result.end(),payload.begin(),payload.end());
        return send(pipe,command,result.data(),static_cast<uint32_t>(result.size()));
    }
};
class Capture {
    std::wstring mode;
    CaptureV2 v2;
    bool active=false;
    uint64_t id=0, nextId=9007199254740993ULL;
    cc::StartRequest config{};
public:
    explicit Capture(const std::wstring& value):mode(value),v2(value){}
    bool version2()const{return mode.rfind(L"cc2-",0)==0;}
    bool enabled()const{return version2()||mode.rfind(L"cc-",0)==0||mode==L"ops-action-callers";}
    bool handles(veh::IpcCommand op)const {
        return enabled()&&op>=veh::IpcCommand::QueryCallerCapture&&op<=veh::IpcCommand::ReadCallerCapture;
    }
    bool handle(HANDLE pipe,uint32_t command,const std::vector<unsigned char>& bytes) {
        if(version2())return v2.handle(pipe,command,bytes);
        const auto op=static_cast<veh::IpcCommand>(command);
        if(op==veh::IpcCommand::QueryCallerCapture) {
            cc::QueryRequest request{};
            if(bytes.size()!=sizeof(request))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            std::memcpy(&request,bytes.data(),sizeof(request));
            if(request.version!=cc::kVersion)return reply(pipe,command,veh::IpcStatus::Unsupported);
            cc::QueryResponse q{};q.status=veh::IpcStatus::Ok;q.version=1;
            q.features=cc::kFeatures;q.maxStackBytes=4096;q.maxRecords=65536;
            q.maxBufferBytes=cc::kMaxBufferBytes;q.maxPageBytes=65536;q.maxFilters=8;
            q.clock=cc::Clock::Tsc;q.clockFrequency=0;q.currentTraceId=id;
            strcpy_s(q.provider,"synthetic-entry");strcpy_s(q.reason,"host fixture only");
            if(mode==L"cc-query-version")q.version=2;
            if(mode==L"cc-query-limits")q.maxPageBytes=65537;
            if(mode==L"cc-query-clock")q.clock=cc::Clock::None;
            if(mode==L"cc-no-filters"){q.features&=~cc::Filters;q.maxFilters=0;}
            if(mode==L"cc-no-x64")q.features&=~cc::X64;
            if(mode==L"cc-low-limit"){q.maxStackBytes=16;q.maxRecords=2;q.maxBufferBytes=1024;}
            if(mode==L"cc-change-export"){q.maxStackBytes=256;q.maxPageBytes=808;}
            return send(pipe,command,&q,mode==L"cc-query-short"?4:sizeof(q));
        }
        uint64_t trace=0,cursor=0;uint32_t maximum=0,maxBytes=65536;
        if(op==veh::IpcCommand::StartCallerCapture) {
            cc::StartRequest r{};
            if(bytes.size()!=sizeof(r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            std::memcpy(&r,bytes.data(),sizeof(r));
            if(r.version!=1)return reply(pipe,command,veh::IpcStatus::Unsupported);
            if(active)return reply(pipe,command,veh::IpcStatus::InvalidState);
            config=r;if(mode!=L"cc-reused-id"||!id)id=++nextId;active=true;
            if(mode==L"cc-auto-stop")active=false;
            trace=id;
        } else if(op==veh::IpcCommand::StopCallerCapture) {
            cc::StopRequest r{};
            if(bytes.size()!=sizeof(r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            std::memcpy(&r,bytes.data(),sizeof(r));trace=r.traceId;
            if(trace==id)active=false;
        } else {
            cc::ReadRequest r{};
            if(bytes.size()!=sizeof(r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            std::memcpy(&r,bytes.data(),sizeof(r));trace=r.traceId;cursor=r.cursor;
            maximum=r.maxRecords;maxBytes=r.maxBytes;
            if(active&&maximum)return reply(pipe,command,veh::IpcStatus::InvalidState);
        }
        if(!id||id!=trace)return reply(pipe,command,veh::IpcStatus::NotFound);
        cc::Response h{};h.status=veh::IpcStatus::Ok;h.version=1;h.traceId=id;h.config=config;
        h.flags=active?cc::Active:0;h.stopReason=active?cc::StopReason::Active:cc::StopReason::User;
        const uint64_t limit=mode==L"cc-large"?32:3;
        h.totalRecords=(std::min)(uint64_t(config.bufferRecords),limit);
        h.totalRecords=(std::min)(h.totalRecords,uint64_t(config.bufferBytes)/(sizeof(cc::Record)+config.stackBytes));
        if(config.maxHits)h.totalRecords=(std::min)(h.totalRecords,config.maxHits);
        h.matchedHits=h.totalRecords;h.filteredHits=config.filterCount?7:0;
        h.clock=cc::Clock::Tsc;
        if(mode==L"cc-auto-stop"){h.stopReason=cc::StopReason::MaxHits;h.matchedHits=config.maxHits;}
        if(mode==L"cc-partial"||mode==L"cc-unreadable")h.flags|=cc::Incomplete;
        if((mode==L"cc-loss"||mode==L"cc-unknown-loss")&&!active) {
            h.flags|=cc::Incomplete|cc::Overflow;h.stopReason=cc::StopReason::Buffer;
            h.lostRecords=mode==L"cc-unknown-loss"?UINT64_MAX:1;h.matchedHits+=1;
        }
        if(mode==L"cc-unknown-filtered")h.filteredHits=UINT64_MAX;
        if(cursor>h.totalRecords)return reply(pipe,command,veh::IpcStatus::InvalidArgs);
        h.cursor=cursor;
        std::vector<unsigned char> payload;
        while(h.count<maximum&&cursor+h.count<h.totalRecords) {
            cc::Record r{};r.flags=cc::CallerValid|cc::TimestampValid;
            r.sequence=cursor+h.count+1;r.timestamp=9007199254741000ULL+r.sequence;
            r.pid=424242;r.tid=mode==L"cc-exited-thread"&&r.sequence==2?0:77;r.cpu=static_cast<uint32_t>(r.sequence%2);
            r.addressBits=mode==L"cc-x86"?32:64;r.validRegisters=cc::kRegisterMask;
            r.functionAddress=config.address;r.callerAddress=0x2000;
            r.registers[cc::Rip]=config.address;r.registers[cc::Rsp]=0x3000;
            r.registers[cc::Rbp]=0x3080;r.registers[cc::Rcx]=0x1234;r.registers[cc::Rflags]=0x202;
            r.stackRequested=r.stackCaptured=config.stackBytes;
            r.stackStatus=config.stackBytes?cc::StackStatus::Complete:cc::StackStatus::NotRequested;
            if(mode==L"cc-partial"&&r.sequence==2&&config.stackBytes>16){r.stackCaptured=16;r.stackStatus=cc::StackStatus::Partial;}
            if(mode==L"cc-unreadable"&&config.stackBytes){r.stackCaptured=0;r.stackStatus=cc::StackStatus::Unreadable;}
            r.recordBytes=sizeof(r)+r.stackCaptured;
            if(sizeof(h)+payload.size()+r.recordBytes>maxBytes)break;
            if(mode==L"cc-filter-mismatch")r.registers[cc::Rcx]=0x9999;
            if(mode==L"cc-bad-sequence")++r.sequence;
            if(mode==L"cc-bad-registers")r.validRegisters&=~(1u<<cc::Rsp);
            if(mode==L"cc-bad-width"){r.addressBits=32;r.registers[cc::Rcx]=UINT64_MAX;}
            if(mode==L"cc-stack-wrap")r.registers[cc::Rsp]=UINT64_MAX-8;
            if(mode==L"cc-bad-stack")++r.stackCaptured;
            if(mode==L"cc-no-timestamp"){r.flags&=~cc::TimestampValid;r.timestamp=0;}
            const auto offset=payload.size();payload.resize(offset+sizeof(r)+r.stackCaptured);
            std::memcpy(payload.data()+offset,&r,sizeof(r));
            for(uint32_t i=0;i<r.stackCaptured;++i)payload[offset+sizeof(r)+i]=static_cast<unsigned char>(i);
            ++h.count;
        }
        h.nextCursor=cursor+h.count;h.payloadBytes=static_cast<uint32_t>(payload.size());
        if(mode==L"cc-bad-config")++h.config.durationMs;
        if(mode==L"cc-change-export"&&cursor)++h.config.durationMs;
        if(mode==L"cc-bad-cursor")++h.nextCursor;
        if(mode==L"cc-bad-count")++h.count;
        std::vector<unsigned char> result(sizeof(h)+payload.size());
        std::memcpy(result.data(),&h,sizeof(h));
        if(!payload.empty())std::memcpy(result.data()+sizeof(h),payload.data(),payload.size());
        return send(pipe,command,result.data(),mode==L"cc-reply-short"?4:static_cast<uint32_t>(result.size()));
    }
};
}
