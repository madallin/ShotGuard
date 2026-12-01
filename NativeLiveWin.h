#pragma once
// Included after the existing recorder helpers. Voluntary localhost transport only.
#include "NativeTransport.h"
namespace native_live {
using sg262::Bytes;
using sg262::require;
struct Socket { SOCKET value=INVALID_SOCKET; ~Socket(){if(value!=INVALID_SOCKET)closesocket(value);} };
struct Digest {
 BCRYPT_ALG_HANDLE alg=nullptr; BCRYPT_HASH_HANDLE h=nullptr; std::vector<unsigned char> obj;
 ~Digest(){if(h)BCryptDestroyHash(h);if(alg)BCryptCloseAlgorithmProvider(alg,0);}
 void init(){DWORD n=0,used=0;require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"SHA provider");require(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&n),sizeof(n),&used,0)>=0,"SHA object size");obj.resize(n);require(BCryptCreateHash(alg,&h,obj.data(),n,nullptr,0,0)>=0,"SHA init");}
 void add(const Bytes& b){require(BCryptHashData(h,reinterpret_cast<PUCHAR>(const_cast<char*>(b.data())),static_cast<ULONG>(b.size()),0)>=0,"SHA update");}
 Bytes finish(){Bytes b(32,'\0');require(BCryptFinishHash(h,reinterpret_cast<PUCHAR>(b.data()),32,0)>=0,"SHA finish");return b;}
};
static Bytes recvExact(SOCKET s,size_t n){Bytes b(n,'\0');size_t p=0;while(p<n){int r=recv(s,&b[p],static_cast<int>(n-p),0);require(r>0,"incomplete transport");p+=r;}return b;}
static Bytes auth(const Bytes& k,const Bytes& m){return sg262::unhex(hash(reinterpret_cast<const unsigned char*>(m.data()),static_cast<ULONG>(m.size()),&k));}
static std::string marker(const sg262::Client& c,const char* event){std::ostringstream o;o<<"{\"event\":\""<<event<<"\",\"session\":\""<<c.session<<"\",\"player\":"<<c.player<<",\"connect_seq\":"<<c.connectSeq<<",\"connect_tick\":"<<c.connectTick<<",\"tick\":"<<GetTickCount64()<<'}';return o.str();}
// Read complete lines only, serializing with the existing disk writer. No network IO under lock.
static Bytes readBlock(uint64_t pos){std::lock_guard<std::mutex> lock(frameFileMutex);std::ifstream f(framePath,std::ios::binary|std::ios::ate);require(bool(f),"recording unavailable");auto size=f.tellg();require(size>=0&&static_cast<uint64_t>(size)>=pos,"recording truncated");auto n=static_cast<size_t>(std::min<uint64_t>(65535,static_cast<uint64_t>(size)-pos));if(!n)return {};f.seekg(static_cast<std::streamoff>(pos));Bytes b(n,'\0');require(bool(f.read(&b[0],static_cast<std::streamsize>(n))),"recording read failed");auto end=b.rfind('\n');if(end==Bytes::npos){require(n<65535,"record exceeds block bound");return {};}b.resize(end+1);return b;}
static void diagnostic(const std::string& msg){try{std::ofstream f(framePath.parent_path()/L"ShotGuard-v26_2-transport.log",std::ios::app);f<<msg<<'\n';}catch(...){} }
static DWORD WINAPI run(LPVOID){try{
 auto dir=framePath.parent_path();auto stop=dir/L"ShotGuard-v26_2.stop";
 require(!std::filesystem::exists(stop),"remove stale stop flag");
 std::ifstream keyFile(dir/L"ShotGuard-v26_2.key");std::string keyText,extra;require(bool(keyFile>>keyText)&&!(keyFile>>extra)&&keyText.size()==64,"missing or malformed V26.2 key");auto key=sg262::unhex(keyText);
 Socket s;s.value=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);require(s.value!=INVALID_SOCKET,"socket failed");DWORD timeout=120000;require(setsockopt(s.value,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout))==0,"receive timeout setup");timeout=8000;require(setsockopt(s.value,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout))==0,"send timeout setup");
 sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_port=htons(7786);addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(connect(s.value,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0,"collector unavailable");
 Bytes nonce(32,'\0');require(BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(nonce.data()),32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0,"random nonce failed");
 sg262::Client client([&](size_t n){return recvExact(s.value,n);},[&](const Bytes& b){require(sendAll(s.value,b),"send failed");},auth);client.handshake(key,nonce,0);SecureZeroMemory(&key[0],key.size());SecureZeroMemory(&keyText[0],keyText.size());timeout=8000;require(setsockopt(s.value,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout))==0,"receive timeout setup");
 const auto start=marker(client,"v262_session_challenge");queueFrame(start);diagnostic("V26_2_NATIVE_AUTHENTICATED "+client.session);
 Digest digest;digest.init();uint64_t pos=0;bool sawStart=false;std::string seal;auto begun=GetTickCount64();ULONGLONG sealAt=0;
 for(;;){auto now=GetTickCount64();require(now-begun<900000,"session duration exceeded");
  if(seal.empty()&&std::filesystem::exists(stop)){seal=marker(client,"v262_session_seal");queueFrame(seal);sealAt=now;}
  if(sealAt)require(now-sealAt<30000,"seal not transferred before deadline");
  auto b=readBlock(pos);if(b.empty()){client.heartbeat();Sleep(250);continue;}
  if(sg262::sealedPrefix(b,start))sawStart=true;
  size_t end=seal.empty()?0:sg262::sealedPrefix(b,seal);if(end)b.resize(end);
  require(pos+b.size()<=128ull*1024*1024,"capture byte limit");client.data(b);digest.add(b);pos+=b.size();
  if(end){require(sawStart,"challenge marker missing");client.finish(pos,digest.finish());require(shutdown(s.value,SD_SEND)==0,"shutdown failed");client.receipt();diagnostic("V26_2_NATIVE_RECEIPT "+client.session+" bytes="+std::to_string(pos));return 0;}
 }
 }catch(const std::exception& e){diagnostic(std::string("V26_2_NATIVE_INCOMPLETE ")+e.what());return 1;}catch(...){diagnostic("V26_2_NATIVE_INCOMPLETE unknown error");return 1;}}
}
