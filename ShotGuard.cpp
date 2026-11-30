// Voluntarily installed 32-bit Windows ASI; local test only.
// Reads ONLY the current game's executable .text section; no process injection,
// no scanning other processes, no hooks, no memory writes, no packet modification.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <vector>
#include <string>
#include <fstream>
#include <filesystem>
#include <cstring>
#include <algorithm>
#include <cstdio>
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"bcrypt.lib")
static HMODULE selfModule;
static std::filesystem::path diagnosticPath;
static std::vector<unsigned char> previousText;
static DWORD previousRva=0;
static unsigned long sampleNumber=0;
// Diagnostic only. Blocks are relative to the beginning of the PE .text
// section. No baseline is trusted, no changed block is ignored or whitelisted.
static void recordText(const std::vector<unsigned char>& snapshot,DWORD rva,const std::string& digest){
 ++sampleNumber;
 std::ofstream out(diagnosticPath,std::ios::app);
 if(out){
  out<<"sample="<<sampleNumber<<" tick="<<GetTickCount64()<<" sha256="<<digest
     <<" text_rva=0x"<<std::hex<<rva<<std::dec<<" bytes="<<snapshot.size();
  if(previousText.size()!=snapshot.size()||previousRva!=rva){out<<" initial_snapshot";}
  else{
   size_t count=0;std::string offsets;constexpr size_t block=4096;
   for(size_t i=0;i<snapshot.size();i+=block){
    const size_t n=std::min(block,snapshot.size()-i);
    if(std::memcmp(snapshot.data()+i,previousText.data()+i,n)!=0){
     ++count;if(count<=16){char tmp[32];std::snprintf(tmp,sizeof(tmp)," 0x%08lx",static_cast<unsigned long>(rva+i));offsets+=tmp;}
    }
   }
   out<<" changed_blocks="<<count<<" first_changed_rvas="<<offsets;
  }
  out<<'\n';
 }
 previousText=snapshot;previousRva=rva;
}
static std::string hex(const unsigned char* p,size_t n){static constexpr char d[]="0123456789abcdef";std::string s;for(size_t i=0;i<n;++i){s+=d[p[i]>>4];s+=d[p[i]&15];}return s;}
static bool isHex(const std::string& s){return s.size()==64&&s.find_first_not_of("0123456789abcdef")==std::string::npos;}
static std::string hash(const unsigned char* p,ULONG n,const std::string* key=nullptr){
 BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE h=nullptr;DWORD len=0,used=0;std::array<unsigned char,32> out{};std::string result;
 if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,key?BCRYPT_ALG_HANDLE_HMAC_FLAG:0)<0)return {};
 if(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&len),sizeof(len),&used,0)>=0){
  std::vector<unsigned char> obj(len);
  if(BCryptCreateHash(alg,&h,obj.data(),len,key?reinterpret_cast<PUCHAR>(const_cast<char*>(key->data())):nullptr,key?static_cast<ULONG>(key->size()):0,0)>=0){
   if(BCryptHashData(h,const_cast<PUCHAR>(p),n,0)>=0&&BCryptFinishHash(h,out.data(),static_cast<ULONG>(out.size()),0)>=0)result=hex(out.data(),out.size());
   BCryptDestroyHash(h);
  }
 }
 BCryptCloseAlgorithmProvider(alg,0);return result;
}
static bool readable(const unsigned char* p,size_t n){
 while(n){MEMORY_BASIC_INFORMATION m{};if(!VirtualQuery(p,&m,sizeof(m))||m.State!=MEM_COMMIT||(m.Protect&(PAGE_NOACCESS|PAGE_GUARD)))return false;
  auto k=static_cast<size_t>(static_cast<const unsigned char*>(m.BaseAddress)+m.RegionSize-p);if(!k)return false;k=std::min(k,n);p+=k;n-=k;
 }return true;
}
static std::string gameText(){
 auto base=reinterpret_cast<const unsigned char*>(GetModuleHandleW(nullptr));if(!base||!readable(base,sizeof(IMAGE_DOS_HEADER)))return {};
 auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0||dos->e_lfanew>0x100000)return {};
 auto nt=reinterpret_cast<const IMAGE_NT_HEADERS32*>(base+dos->e_lfanew);if(!readable(reinterpret_cast<const unsigned char*>(nt),sizeof(*nt))||nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR32_MAGIC)return {};
 auto secs=IMAGE_FIRST_SECTION(nt);auto count=nt->FileHeader.NumberOfSections;if(!count||count>96||!readable(reinterpret_cast<const unsigned char*>(secs),count*sizeof(IMAGE_SECTION_HEADER)))return {};
 for(unsigned i=0;i<count;++i){const auto& s=secs[i];if(std::memcmp(s.Name,".text",6))continue;
  auto n=s.Misc.VirtualSize;auto size=nt->OptionalHeader.SizeOfImage;if(!n||s.VirtualAddress>=size||n>size-s.VirtualAddress)return {};
  auto p=base+s.VirtualAddress;if(!readable(p,n))return {};
  // Copy once so the whole digest and changed-block comparison use the same
  // captured bytes. This is not an atomic snapshot of executing game memory.
  std::vector<unsigned char> snapshot(p,p+n);
  auto digest=hash(snapshot.data(),n);if(isHex(digest))recordText(snapshot,s.VirtualAddress,digest);return digest;
 }return {};
}
static bool sendAll(SOCKET s,const std::string& data){size_t i=0;while(i<data.size()){int n=send(s,data.data()+i,static_cast<int>(data.size()-i),0);if(n<=0)return false;i+=n;}return true;}
static std::string line(SOCKET s){std::string r;char c;while(r.size()<128){if(recv(s,&c,1,0)!=1)return {};if(c=='\n')return r;r+=c;}return {};}
static void heartbeat(const std::string& token){
 SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s==INVALID_SOCKET)return;
 DWORD timeout=3000;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
 sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_port=htons(7778);addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(connect(s,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0){auto nonce=line(s);auto digest=gameText();if(isHex(nonce)&&isHex(digest)){auto msg=nonce+":"+digest;auto sig=hash(reinterpret_cast<const unsigned char*>(msg.data()),static_cast<ULONG>(msg.size()),&token);if(isHex(sig)&&sendAll(s,digest+" "+sig+"\n"))line(s);}}
 closesocket(s);
}
static DWORD WINAPI worker(LPVOID){
 wchar_t path[32768]{};auto n=GetModuleFileNameW(selfModule,path,32768);if(!n||n>=32768)return 0;
 diagnosticPath=std::filesystem::path(path).parent_path()/L"ShotGuard-diagnostic.log";
 std::ifstream f(std::filesystem::path(path).parent_path()/L"ShotGuard.token");std::string token;f>>token;if(!isHex(token))return 0;
 WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 0;
 // Pin this voluntary module for the lifetime of the process to avoid unloading
 // code while the worker is active. The game process exit stops the thread.
 HMODULE pin=nullptr;GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,reinterpret_cast<LPCWSTR>(&worker),&pin);
 for(;;){heartbeat(token);Sleep(2000);}
}
BOOL WINAPI DllMain(HINSTANCE instance,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH){selfModule=instance;DisableThreadLibraryCalls(instance);HANDLE thread=CreateThread(nullptr,0,worker,nullptr,0,nullptr);if(thread)CloseHandle(thread);}return TRUE;}
