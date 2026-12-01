#pragma once
// Binary-safe V26 wire client. No game memory access; portable for protocol testing.
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
namespace sg262 {
using Bytes=std::string;
using Mac=std::function<Bytes(const Bytes&,const Bytes&)>;
using Read=std::function<Bytes(size_t)>;
using Write=std::function<void(const Bytes&)>;
inline Bytes literal(const char* p,size_t n){return Bytes(p,n);}
inline Bytes be(uint64_t n,unsigned count){Bytes b;for(unsigned i=count;i>0;--i)b.push_back(static_cast<char>((n>>((i-1)*8))&255));return b;}
inline uint32_t u32(const Bytes& b,size_t p){uint32_t x=0;for(size_t i=p;i<p+4;++i)x=(x<<8)|static_cast<unsigned char>(b.at(i));return x;}
inline bool equal(const Bytes& a,const Bytes& b){if(a.size()!=b.size())return false;unsigned d=0;for(size_t i=0;i<a.size();++i)d|=static_cast<unsigned char>(a[i])^static_cast<unsigned char>(b[i]);return d==0;}
inline void require(bool b,const char* why){if(!b)throw std::runtime_error(why);}
inline Bytes hex(const Bytes& b){const char* h="0123456789abcdef";Bytes s;for(unsigned char c:b){s+=h[c>>4];s+=h[c&15];}return s;}
inline Bytes unhex(const Bytes& s){require(s.size()%2==0,"hex length");Bytes b;auto nib=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;throw std::runtime_error("invalid hex");};for(size_t i=0;i<s.size();i+=2)b+=static_cast<char>(nib(s[i])*16+nib(s[i+1]));return b;}
class Client {
 Read read; Write write; Mac hmac; Bytes tx,rx,prev; uint64_t seq=1; bool ended=false;
 Bytes mac(const Bytes& k,const Bytes& m){auto v=hmac(k,m);require(v.size()==32,"HMAC failed");return v;}
 void check(const Bytes& a,const Bytes& b){require(equal(a,b),"authentication failed");}
 void record(unsigned char kind,const Bytes& payload){require(!ended,"already ended");require((kind==1&&!payload.empty()&&payload.size()<=65536)||(kind==2&&payload.size()==40),"bad record");auto head=Bytes(1,static_cast<char>(kind))+be(seq,8)+be(payload.size(),4);auto tag=mac(tx,literal("record\0",7)+prev+head+payload);write(head+payload+tag);prev=tag;++seq;ended=kind==2;}
 public:
 Bytes session;uint32_t player=0,connectSeq=0,connectTick=0;
 Client(Read r,Write w,Mac m):read(r),write(w),hmac(m){}
 void handshake(const Bytes& master,const Bytes& cn,uint32_t expectedPlayer){
  require(master.size()==32&&cn.size()==32,"bad credentials");const auto magic=literal("SG25/1\0",7);auto key=mac(master,literal("SG26/live-sidecar/v1\0",21));
  check(read(magic.size()),magic);auto sn=read(32);require(sn.size()==32,"nonce missing");check(read(32),mac(key,magic+literal("challenge\0",10)+sn));
  auto root=mac(key,magic+literal("root\0",5)+sn+cn);tx=mac(root,"client-to-server");rx=mac(root,"server-to-client");
  write(cn+mac(key,magic+literal("client-proof\0",13)+sn+cn));check(read(32),mac(rx,literal("accepted\0",9)+sn+cn));
  auto context=read(12);require(context.size()==12,"bad context");check(read(32),mac(rx,literal("context\0",8)+context));player=u32(context,0);connectSeq=u32(context,4);connectTick=u32(context,8);require(player==expectedPlayer,"unexpected player slot");
  tx=mac(tx,literal("bound\0",6)+context);prev=mac(tx,literal("chain-start\0",12));session=hex(sn);
 }
 void data(const Bytes& b){require(!b.empty()&&b.size()<=65535,"bad data length");record(1,"D"+b);receipt();}
 void heartbeat(){record(1,"H");receipt();}
 void finish(uint64_t count,const Bytes& digest){require(count&&digest.size()==32,"invalid final digest");record(2,be(count,8)+digest);}
 void receipt(){check(read(32),mac(rx,literal("live-ack\0",9)+prev));}
};
// Whole-line prefix ending at the first exact seal marker; CRLF and LF supported.
inline size_t sealedPrefix(const Bytes& b,const Bytes& marker){size_t start=0;while(start<b.size()){auto end=b.find('\n',start);if(end==Bytes::npos)break;auto len=end-start;if(len&&b[end-1]=='\r')--len;if(b.compare(start,len,marker)==0)return end+1;start=end+1;}return 0;}
}
