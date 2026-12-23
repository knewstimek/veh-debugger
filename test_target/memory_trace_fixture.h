#pragma once
// Host-only synthetic provider of memory traces; it watches nothing.
#include "memory_trace_protocol.h"
#include <algorithm>
namespace memoryfixture {
namespace mt=veh::memorytrace;
class Trace {
    struct Entry {uint64_t id;mt::StartRequest config;mt::StopReason reason;};
    std::wstring mode;
    std::vector<Entry> entries;
    uint64_t nextId=9007199254740993ULL;
    template<class T> static bool take(const std::vector<unsigned char>& bytes,T& out) {
        if(bytes.size()!=sizeof(out))return false;
        std::memcpy(&out,bytes.data(),sizeof(out));return true;
    }
    // Three instructions: a kernel reader, one whose thread is unknown and a 32-bit one.
    mt::Instruction instruction(uint64_t index,const mt::StartRequest& config)const {
        mt::Instruction r{};r.address=index==2?0x401000:0xFFFFF80000002000ULL+index*0x10;r.hits=5-index;
        r.firstTimestamp=1000000000+index*1000;r.lastTimestamp=r.firstTimestamp+60000000000ULL;
        r.range=index==1&&config.rangeCount>1?1:0;r.access=index==1?mt::Read|mt::Write:mt::Read;
        r.dataAddress=config.ranges[r.range].address+index;r.flags=mt::DataAddressValid|(index==2?mt::Code32:mt::KernelMode);
        if(index!=1){r.flags|=mt::ThreadValid;r.pid=index?424242:4;r.tid=index?77:8;}
        if(index==1)r.flags|=mt::OtherAddress;
        r.validRegisters=index==2?0x300FF:0x3FFFF;r.registers[2]=0x1234;r.registers[16]=r.address;
        r.stackBytes=index==1?16:mt::kStackBytes;
        for(uint32_t i=0;i<r.stackBytes;++i)r.stack[i]=static_cast<uint8_t>(i%8?0:i/8+1);
        if(mode==L"mt-bad-range")r.range=9;
        return r;
    }
    // A failed reply: its legacy prefix T and the backend's reason.
    template<class T> bool refuse(HANDLE pipe,uint32_t command,const char* reason) {
        T h{};h.status=veh::IpcStatus::Error;
        const veh::FailureReasonV1 header{1,static_cast<uint32_t>(std::strlen(reason))};
        std::vector<unsigned char> out(sizeof(h)+sizeof(header)+header.size);
        std::memcpy(out.data(),&h,sizeof(h));std::memcpy(out.data()+sizeof(h),&header,sizeof(header));
        std::memcpy(out.data()+sizeof(h)+sizeof(header),reason,header.size);
        return send(pipe,command,out.data(),static_cast<uint32_t>(out.size()));
    }
public:
    explicit Trace(const std::wstring& value):mode(value){}
    bool enabled()const{return mode.rfind(L"mt-",0)==0;}
    bool handles(veh::IpcCommand op)const {
        return enabled()&&(op==veh::IpcCommand::TraceMemoryCollect||
            (op>=veh::IpcCommand::QueryMemoryTrace&&op<=veh::IpcCommand::ReadMemoryTrace));
    }
    bool handle(HANDLE pipe,uint32_t command,const std::vector<unsigned char>& bytes) {
        const auto op=static_cast<veh::IpcCommand>(command);
        if(op==veh::IpcCommand::TraceMemoryCollect) {
            struct {veh::TraceMemoryCollectResponse head;veh::TraceMemoryCollectEntry entry;} r{};
            veh::TraceMemoryCollectRequest q{};
            if(!take(bytes,q))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            if(mode==L"mt-refuse")return refuse<veh::TraceMemoryCollectResponse>(pipe,command,"not mapped in the kernel now");
            r.head={veh::IpcStatus::Ok,1,q.size,0};r.entry.instructionAddress=0xFFFFF80000002000ULL;r.entry.hits=q.size;r.entry.access=q.access;
            return send(pipe,command,&r,sizeof(r));
        }
        if(op==veh::IpcCommand::QueryMemoryTrace) {
            mt::QueryResponse q{};q.status=veh::IpcStatus::Ok;q.version=mt::kVersion;q.features=mt::kFeatures;
            q.maxTraces=2;q.maxRanges=3;q.maxRangeBytes=mt::kMaxRangeBytes;q.maxInstructions=mt::kMaxInstructions;
            q.maxDurationMs=mt::kMaxDurationMs;q.maxPageBytes=mt::kMaxPageBytes;q.clock=mt::Clock::MonotonicNs;q.clockFrequency=1000000000;
            for(const auto& e:entries)q.traceIds[q.traceCount++]=e.id;
            strcpy_s(q.provider,"synthetic-memory");strcpy_s(q.reason,"host fixture only");
            return send(pipe,command,&q,sizeof(q));
        }
        uint64_t trace=0,cursor=0;uint32_t maximum=0,maxBytes=mt::kMaxPageBytes;
        if(op==veh::IpcCommand::StartMemoryTrace) {
            mt::StartRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            if(mode==L"mt-refuse")return refuse<mt::Response>(pipe,command,"not mapped in the kernel now");
            if(entries.size()==2)return reply(pipe,command,veh::IpcStatus::LimitReached);
            trace=++nextId;entries.push_back({trace,r,mt::StopReason::Active});
        } else if(op==veh::IpcCommand::StopMemoryTrace) {
            mt::StopRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            trace=r.traceId;
        } else {
            mt::ReadRequest r{};
            if(!take(bytes,r))return reply(pipe,command,veh::IpcStatus::InvalidArgs);
            trace=r.traceId;cursor=r.cursor;maximum=r.maxInstructions;maxBytes=r.maxBytes;
        }
        const auto entry=std::find_if(entries.begin(),entries.end(),[&](const Entry& e){return e.id==trace;});
        if(entry==entries.end())return reply(pipe,command,veh::IpcStatus::NotFound);
        if(op==veh::IpcCommand::StopMemoryTrace)entry->reason=mt::StopReason::User;
        mt::Response h{};h.status=veh::IpcStatus::Ok;h.version=mt::kVersion;h.traceId=trace;h.config=entry->config;
        h.stopReason=entry->reason;h.flags=entry->reason==mt::StopReason::Active?mt::Active:0u;
        h.totalInstructions=3;h.hits=14;h.lostHits=1;h.unlistedHits=1;h.flags|=mt::Incomplete;
        h.clock=mt::Clock::MonotonicNs;h.clockFrequency=1000000000;h.startTimestamp=1000000000;h.startUtcNs=1790000000000000000ULL;
        for(uint32_t i=0;i<h.config.rangeCount;++i)h.ranges[i]={entry->reason,i==2?mt::NoPage:0u,i?0u:14u,0,500};
        if(cursor>h.totalInstructions)return reply(pipe,command,veh::IpcStatus::InvalidArgs);
        h.cursor=cursor;
        std::vector<unsigned char> out(sizeof(h));
        while(h.count<maximum&&cursor+h.count<h.totalInstructions&&out.size()+sizeof(mt::Instruction)<=maxBytes) {
            const auto r=instruction(cursor+h.count++,h.config);
            const auto* data=reinterpret_cast<const unsigned char*>(&r);out.insert(out.end(),data,data+sizeof(r));
        }
        h.nextCursor=cursor+h.count;h.payloadBytes=static_cast<uint32_t>(out.size()-sizeof(h));
        if(mode==L"mt-bad-count")++h.count;
        std::memcpy(out.data(),&h,sizeof(h));
        return send(pipe,command,out.data(),static_cast<uint32_t>(out.size()));
    }
};
}
