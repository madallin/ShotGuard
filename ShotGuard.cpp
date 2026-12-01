// V26.2 experimental lifecycle recorder (optional native localhost transport). Voluntarily installed 32-bit Windows ASI; local test only.
// Local opt-in game instrumentation. Reads the current game only.
// MinHook installs a diagnostic detour only on an explicitly enabled, matching build.
// No packet modification, remote injection, or other-process scanning.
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
#include <MinHook.h>
#include <mutex>
#include <deque>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <cstdint>
#include <atomic>
#include <intrin.h>
#include <xmmintrin.h>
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

// Build-specific experiment. These disk hashes establish compatibility only.
static constexpr char expectedGame[]="b5171a83f8d04247f90a8f845a1a81753deaa2d111f1087e0f7300d9b537c611";
static constexpr char expectedSamp[]="7e30f3c9cd99d5e2932410f486e8139affa2dad19bd65ad9c328f6a4071943f7";
static constexpr unsigned char expectedFire[]={0x6a,0xff,0x68,0xbb,0x8e,0x84,0x00,0x64,0xa1,0x00,0x00,0x00,0x00,0x50,0x64,0x89,0x25,0x00,0x00,0x00,0x00,0x81,0xec,0x98,0x01,0x00,0x00,0x53,0x55,0x56,0x57,0x8b,0xbc,0x24,0xb8,0x01,0x00,0x00,0x33,0xed,0x3b,0xfd,0x8b,0xf1,0x89,0x74,0x24,0x50,0x74,0x19,0x8a,0x47,0x36,0x24,0x07,0x3c,0x03,0x75,0x10,0x8b,0x0e,0x51,0x8b,0xcf};
static std::filesystem::path framePath;
static std::mutex frameMutex;
static std::mutex frameFileMutex; // Serialize status and batch writes.
static constexpr size_t frameCapacity=16384;
static constexpr DWORD flushIntervalMs=50;
static std::deque<std::string> frames;
static std::atomic<unsigned long> dropped{0};
static std::atomic<unsigned long long> shotId{0};
static bool recorderAttempted=false;
static bool recorderAllowed=false;
static bool raysRequested=false;
static bool raysEnabled=false;
static bool fireEnabled=false;
static std::array<std::string,8> diskHashes{};
static bool infoRequested=false;
static bool taskRequested=false,dispatchRequested=false,updateRequested=false;
static std::atomic<unsigned long long> lifecycleId{0};
static thread_local unsigned long long taskScope=0,dispatchScope=0,updateScope=0;
static thread_local uintptr_t dispatchWeapon=0;
struct DispatchWeaponScope {
 uintptr_t saved;
 explicit DispatchWeaponScope(uintptr_t w):saved(dispatchWeapon){dispatchWeapon=w;}
 ~DispatchWeaponScope(){dispatchWeapon=saved;}
};
struct LifecycleScope {
 unsigned long long& slot; unsigned long long saved;
 LifecycleScope(unsigned long long& s,unsigned long long id):slot(s),saved(s){slot=id;}
 ~LifecycleScope(){slot=saved;}
};
static thread_local unsigned long long activeShot=0;
static thread_local unsigned int nextRay=0;
// A nested call must restore the surrounding shot scope, even on C++ unwind.
struct ShotScope {
 unsigned long long savedShot; unsigned int savedRay;
 explicit ShotScope(unsigned long long id):savedShot(activeShot),savedRay(nextRay){activeShot=id;nextRay=0;}
 ~ShotScope(){activeShot=savedShot;nextRay=savedRay;}
};
static void recordStatus(const std::string& msg){
 std::lock_guard<std::mutex> fileLock(frameFileMutex);
 std::ofstream out(framePath,std::ios::app); if(out)out<<"{\"event\":\"status\",\"state\":\""<<msg<<"\"}\n";
}
static void flushFrames(){
 std::deque<std::string> pending; {std::lock_guard<std::mutex> lock(frameMutex);pending.swap(frames);}
 if(pending.empty()&&!dropped.load())return;
 std::lock_guard<std::mutex> fileLock(frameFileMutex);
 std::ofstream out(framePath,std::ios::app);if(!out){dropped+=static_cast<unsigned long>(pending.size());return;}
 for(const auto& row:pending)out<<row<<'\n';
 auto n=dropped.exchange(0);if(n)out<<"{\"event\":\"dropped\",\"count\":"<<n<<"}\n";
 out.flush();if(!out)dropped+=n+static_cast<unsigned long>(pending.size());
}
static void queueFrame(std::string row){
 std::lock_guard<std::mutex> lock(frameMutex);if(frames.size()>=frameCapacity){++dropped;return;}frames.push_back(std::move(row));
}
static std::string fileDigest(const std::filesystem::path& file){
 std::ifstream f(file,std::ios::binary|std::ios::ate);if(!f)return {};auto n=f.tellg();
 if(n<=0||n>32*1024*1024)return {};std::vector<unsigned char> data(static_cast<size_t>(n));f.seekg(0);
 if(!f.read(reinterpret_cast<char*>(data.data()),static_cast<std::streamsize>(data.size())))return {};
 return hash(data.data(),static_cast<ULONG>(data.size()));
}
template<class T> static bool get(uintptr_t address,T& out){
 SIZE_T n=0;return address&&ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<const void*>(address),&out,sizeof(T),&n)&&n==sizeof(T);
}
static uintptr_t gameAddress(uintptr_t va){return reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))+(va-0x400000);}
struct Vec3{float x,y,z;};
static bool finite(Vec3 v){return std::isfinite(v.x)&&std::isfinite(v.y)&&std::isfinite(v.z);}
static void number(std::ostream& out,float v){if(std::isfinite(v))out<<std::showpoint<<v;else out<<"null";}
static void vectorJson(std::ostream& out,const Vec3* p){Vec3 v{};if(!p||!get(reinterpret_cast<uintptr_t>(p),v)||!finite(v)){out<<"null";return;}out<<std::showpoint<<'['<<v.x<<','<<v.y<<','<<v.z<<']';}
static void floatJson(std::ostream& out,uintptr_t addr){float v=0;if(get(addr,v))number(out,v);else out<<"null";}
static uintptr_t localPed(){uintptr_t ped=0;get(gameAddress(0xB7CD98),ped);return ped;}
static void captureState(std::ostream& out,uintptr_t ped){
 unsigned long flags=0;
 out<<"\"half_spread_flag\":";if(get(ped+0x46C,flags))out<<((flags&0x04000000UL)?"true":"false");else out<<"null";
 out<<",\"sway_rate\":";floatJson(out,gameAddress(0x8D6118));
 out<<",\"spread_scale\":";floatJson(out,gameAddress(0x8D6110));
 out<<",\"spread_range\":";floatJson(out,gameAddress(0x8D6114));out<<',';
 uintptr_t pd=0;unsigned char acc=0,active=255;unsigned short mode=0;unsigned long clock=0;
 out<<"\"game_ms\":";if(get(gameAddress(0xB7CB84),clock))out<<clock;else out<<"null";
 out<<",\"timestep\":";floatJson(out,gameAddress(0xB7CB5C));
 out<<",\"ped_accuracy\":";if(get(ped+0x71A,acc))out<<unsigned(acc);else out<<"null";
 out<<",\"attack_counter\":";if(get(ped+0x480,pd)&&pd)floatJson(out,pd+0x2C);else out<<"null";
 out<<",\"aspect\":";floatJson(out,gameAddress(0xC3EFA4));
 out<<",\"crosshair_x\":";floatJson(out,gameAddress(0xB6EC14));
 out<<",\"crosshair_y\":";floatJson(out,gameAddress(0xB6EC10));
 auto cam=gameAddress(0xB6F028);
 if(get(cam+0x59,active)&&active<3){
  auto c=cam+0x174+static_cast<uintptr_t>(active)*0x238;
  out<<",\"active_camera\":"<<unsigned(active)<<",\"camera_mode\":";if(get(c+0xC,mode))out<<mode;else out<<"null";
  out<<",\"fov\":";floatJson(out,c+0xB4);
  out<<",\"camera\":";vectorJson(out,reinterpret_cast<Vec3*>(c+0x19C));
  out<<",\"front\":";vectorJson(out,reinterpret_cast<Vec3*>(c+0x190));
  out<<",\"up\":";vectorJson(out,reinterpret_cast<Vec3*>(c+0x1B4));
 }else out<<",\"active_camera\":null";
}
// SDK layout for the fingerprint-gated local player only. No target object
// dereference, no raw pointer disclosure, no extra native calls or hooks.
static bool aimRequested=false;
static void boolJson(std::ostream& out,bool known,bool value){if(!known)out<<"null";else out<<(value?"true":"false");}
static void aimingJson(std::ostream& out,uintptr_t ped,void* entity,Vec3* target){
 uintptr_t pd=0,locked=0,playerTarget=0,vehicle=0;
 uint32_t flags=0,pflags=0,state=0,bone=0;uint8_t slot=0;
 const bool pKnown=get(ped+0x480,pd)&&pd;
 const bool flagsKnown=pKnown&&get(pd+0x34,flags);
 const bool lockKnown=get(ped+0x71C,locked),playerKnown=get(ped+0x79C,playerTarget);
 const bool pfKnown=get(ped+0x46C,pflags),vehicleKnown=get(ped+0x58C,vehicle);
 auto ent=reinterpret_cast<uintptr_t>(entity);
 out<<"{\"schema\":1,\"target_pointer_present\":"<<(target?"true":"false");
 out<<",\"have_target_selected\":";boolJson(out,flagsKnown,(flags&4)!=0);
 out<<",\"free_aiming\":";boolJson(out,flagsKnown,(flags&8)!=0);
 out<<",\"is_aiming_gun\":";boolJson(out,pfKnown,(pflags&16)!=0);
 out<<",\"in_vehicle_flag\":";boolJson(out,pfKnown,(pflags&256)!=0);
 out<<",\"vehicle_pointer_present\":";boolJson(out,vehicleKnown,vehicle!=0);
 out<<",\"lock_on_pointer_present\":";boolJson(out,lockKnown,locked!=0);
 out<<",\"player_target_pointer_present\":";boolJson(out,playerKnown,playerTarget!=0);
 out<<",\"entity_matches_lock_on\":";boolJson(out,lockKnown&&ent&&locked,ent==locked);
 out<<",\"entity_matches_player_target\":";boolJson(out,playerKnown&&ent&&playerTarget,ent==playerTarget);
 out<<",\"ped_state\":";if(get(ped+0x530,state))out<<state;else out<<"null";
 out<<",\"selected_weapon_slot\":";if(get(ped+0x718,slot))out<<unsigned(slot);else out<<"null";
 out<<",\"target_bone\":";if(pKnown&&get(pd+0x70,bone))out<<bone;else out<<"null";
 out<<",\"target_bone_offset\":";vectorJson(out,pKnown?reinterpret_cast<Vec3*>(pd+0x74):nullptr);
 out<<'}';
}
// Module-relative caller location only; do not dump pointers or unrelated memory.
static void callerJson(std::ostream& out,void* address){
 auto a=reinterpret_cast<uintptr_t>(address);auto g=gameAddress(0x400000);
 auto sm=reinterpret_cast<uintptr_t>(GetModuleHandleW(L"samp.dll"));
 if(a>=g&&a-g<0x1177000)out<<"{\"module\":\"gta_sa.exe\",\"rva\":"<<(a-g)<<'}';
 else if(sm&&a>=sm&&a-sm<0x330000)out<<"{\"module\":\"samp.dll\",\"rva\":"<<(a-sm)<<'}';
 else out<<"{\"module\":\"other_or_unknown\",\"rva\":null}";
}
static void fpJson(std::ostream& out){
 unsigned short cw=0;
#if defined(_MSC_VER) && defined(_M_IX86)
 __asm { fnstcw cw }
 out<<"{\"x87_control_word\":"<<unsigned(cw);
#else
 out<<"{\"x87_control_word\":null";
#endif
 out<<",\"mxcsr\":";
 if(IsProcessorFeaturePresent(PF_XMMI_INSTRUCTIONS_AVAILABLE))out<<_mm_getcsr();else out<<"null";
 out<<'}';
}
// Observe the game's own lookup calls, not an extra call into the game.
using InfoFn=void*(__cdecl*)(int,unsigned char);
static InfoFn originalInfo=nullptr;
static void* __cdecl recordInfo(int weapon,unsigned char skill){
 void* caller=_ReturnAddress();
 void* result=originalInfo(weapon,skill);
 if(activeShot){try{
  std::ostringstream o;o<<std::setprecision(9)<<"{\"event\":\"weapon_info\",\"shot\":"<<activeShot<<",\"rays_started\":"<<nextRay<<",\"weapon\":"<<weapon<<",\"requested_skill\":"<<unsigned(skill)<<",\"caller\":";callerJson(o,caller);
  std::array<unsigned char,0x70> b{};
  o<<",\"info\":";
  if(!result||!get(reinterpret_cast<uintptr_t>(result),b))o<<"null";
  else{
   auto u32=[&](size_t k){uint32_t v;std::memcpy(&v,b.data()+k,4);return v;};
   auto fl=[&](size_t k){float v;std::memcpy(&v,b.data()+k,4);number(o,v);};
   uint16_t damage=0;std::memcpy(&damage,b.data()+0x22,2);
   o<<"{\"fire_type\":"<<u32(0)<<",\"target_range\":";fl(4);o<<",\"range\":";fl(8);
   o<<",\"damage\":"<<damage<<",\"flags\":"<<u32(0x18)<<",\"skill\":"<<u32(0x30)<<",\"accuracy\":";fl(0x38);
   o<<",\"muzzle\":[";fl(0x24);o<<',';fl(0x28);o<<',';fl(0x2C);o<<"]}";
  }
  o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}}
 return result;
}
using RangeFn=float(__cdecl*)(void*,void*);
static RangeFn originalRange=nullptr;
static float __cdecl recordRange(void* target,void* owner){
 void* caller=_ReturnAddress();
 const float result=originalRange(target,owner);
 if(activeShot){try{
  std::ostringstream o;o<<std::setprecision(9)<<"{\"event\":\"range_multiplier\",\"shot\":"<<activeShot<<",\"rays_started\":"<<nextRay<<",\"target_present\":"<<(target?"true":"false")<<",\"value\":";number(o,result);
  o<<",\"caller\":";callerJson(o,caller);o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}}
 return result;
}
// V22 records function-boundary observations, not the exact internal update
// instruction. Raw binary32 bits avoid additional floating-point conversions.
static void u32Json(std::ostream& o,uintptr_t address){uint32_t x=0;if(get(address,x))o<<x;else o<<"null";}
static void byteJson(std::ostream& o,uintptr_t address){uint8_t x=0;if(get(address,x))o<<unsigned(x);else o<<"null";}
static void presenceJson(std::ostream& o,uintptr_t address){uintptr_t x=0;bool known=get(address,x);boolJson(o,known,x!=0);}
static uintptr_t selectedWeapon(uintptr_t ped){uint8_t slot=255;if(!get(ped+0x718,slot)||slot>=13)return 0;return ped+0x5A0+uintptr_t(slot)*0x1C;}
static void lifecycleScopes(std::ostream& o){
 o<<"{\"task\":"<<taskScope<<",\"dispatch\":"<<dispatchScope<<",\"update\":"<<updateScope<<'}';
}
static void lifecycleSnapshot(std::ostream& o,uintptr_t ped,uintptr_t weapon,uintptr_t task){
 uintptr_t pd=0;bool pdKnown=get(ped+0x480,pd)&&pd;
 o<<"{\"game_ms\":";u32Json(o,gameAddress(0xB7CB84));
 o<<",\"timestep_bits\":";u32Json(o,gameAddress(0xB7CB5C));
 o<<",\"counter_bits\":";if(pdKnown)u32Json(o,pd+0x2C);else o<<"null";
 o<<",\"selected_slot\":";byteJson(o,ped+0x718);
 o<<",\"weapon_state\":";
 if(weapon){o<<"{\"type\":";u32Json(o,weapon);o<<",\"state\":";u32Json(o,weapon+4);o<<",\"clip\":";u32Json(o,weapon+8);o<<",\"total\":";u32Json(o,weapon+12);o<<",\"deadline\":";u32Json(o,weapon+16);o<<'}';}else o<<"null";
 o<<",\"task_raw\":";
 if(task){o<<"{\"byte_08\":";byteJson(o,task+8);o<<",\"byte_0d\":";byteJson(o,task+0xD);o<<",\"byte_0f\":";byteJson(o,task+0xF);o<<",\"byte_10\":";byteJson(o,task+0x10);o<<",\"field_2c_present\":";presenceJson(o,task+0x2C);o<<'}';}else o<<"null";
 o<<'}';
}
static void lifecycleEvent(const char* stage,const char* phase,unsigned long long id,uintptr_t ped,uintptr_t weapon,uintptr_t task,void* caller,int result=-1,int targetPos=-1,int targetEnt=-1,int altPos=-1) noexcept {
 if(!id)return;
 try{
  std::ostringstream o;o<<"{\"event\":\"lifecycle_"<<phase<<"\",\"schema\":1,\"stage\":\""<<stage<<"\",\"call\":"<<id<<",\"thread\":"<<GetCurrentThreadId()<<",\"tick\":"<<GetTickCount64()<<",\"scopes\":";lifecycleScopes(o);
  o<<",\"caller\":";callerJson(o,caller);o<<",\"result\":";if(result<0)o<<"null";else o<<(result?"true":"false");
  if(targetPos>=0){o<<",\"argument_presence\":{\"target_position\":"<<(targetPos?"true":"false")<<",\"target_entity\":"<<(targetEnt?"true":"false")<<",\"alternate_position\":"<<(altPos?"true":"false")<<'}';}
  o<<",\"snapshot\":";lifecycleSnapshot(o,ped,weapon,task);o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}
}
using TaskProcessFn=bool(__thiscall*)(void*,void*);
static TaskProcessFn originalTaskProcess=nullptr;
static bool __fastcall recordTaskProcess(void* task,void*,void* owner){
 void* caller=_ReturnAddress();auto ped=localPed();bool local=ped&&reinterpret_cast<uintptr_t>(owner)==ped;
 auto id=local?++lifecycleId:0;LifecycleScope scope(taskScope,id);
 if(id)lifecycleEvent("task","entry",id,ped,selectedWeapon(ped),reinterpret_cast<uintptr_t>(task),caller);
 bool result=originalTaskProcess(task,owner);
 if(id)lifecycleEvent("task","return",id,ped,selectedWeapon(ped),result?0:reinterpret_cast<uintptr_t>(task),caller,result);
 return result;
}
using DispatchFn=bool(__thiscall*)(void*,void*,Vec3*,Vec3*,void*,Vec3*,Vec3*);
static DispatchFn originalDispatch=nullptr;
static bool __fastcall recordDispatch(void* weapon,void*,void* firing,Vec3* origin,Vec3* muzzle,void* targetEntity,Vec3* target,Vec3* alt){
 void* caller=_ReturnAddress();auto ped=localPed();bool local=ped&&reinterpret_cast<uintptr_t>(firing)==ped;
 auto id=local?++lifecycleId:0;LifecycleScope scope(dispatchScope,id);DispatchWeaponScope weaponScope(id?reinterpret_cast<uintptr_t>(weapon):0);
 if(id)lifecycleEvent("dispatch","entry",id,ped,reinterpret_cast<uintptr_t>(weapon),0,caller,-1,target!=nullptr,targetEntity!=nullptr,alt!=nullptr);
 bool result=originalDispatch(weapon,firing,origin,muzzle,targetEntity,target,alt);
 if(id)lifecycleEvent("dispatch","return",id,ped,reinterpret_cast<uintptr_t>(weapon),0,caller,result);
 return result;
}
using WeaponUpdateFn=void(__thiscall*)(void*,void*);
static WeaponUpdateFn originalWeaponUpdate=nullptr;
static void __fastcall recordWeaponUpdate(void* weapon,void*,void* owner){
 void* caller=_ReturnAddress();auto ped=localPed();bool local=ped&&reinterpret_cast<uintptr_t>(owner)==ped&&reinterpret_cast<uintptr_t>(weapon)==selectedWeapon(ped);
 auto id=local?++lifecycleId:0;LifecycleScope scope(updateScope,id);
 if(id)lifecycleEvent("update","entry",id,ped,reinterpret_cast<uintptr_t>(weapon),0,caller);
 originalWeaponUpdate(weapon,owner);
 if(id)lifecycleEvent("update","return",id,ped,reinterpret_cast<uintptr_t>(weapon),0,caller);
}
using FireFn=bool(__thiscall*)(void*,void*,Vec3*,Vec3*,void*,Vec3*,Vec3*,bool,bool);
static FireFn originalFire=nullptr;
static bool __fastcall recordFire(void* weapon,void*,void* firing,Vec3* origin,Vec3* muzzle,void* targetEntity,Vec3* target,Vec3* driveBy,bool arg6,bool flash){
 void* caller=_ReturnAddress();
 auto ped=localPed();bool local=ped&&reinterpret_cast<uintptr_t>(firing)==ped;unsigned long long id=0;
 // Never let diagnostic exceptions skip the original call.
 if(local){try{
  id=++shotId;std::ostringstream o;o<<std::setprecision(9);unsigned long w=0,ammo=0;
  o<<"{\"event\":\"fire_entry\",\"shot\":"<<id<<",\"tick\":"<<GetTickCount64()<<",\"weapon\":";
  if(get(reinterpret_cast<uintptr_t>(weapon),w))o<<w;else o<<"null";
  o<<",\"ammo_total\":";if(get(reinterpret_cast<uintptr_t>(weapon)+0xC,ammo))o<<ammo;else o<<"null";
  o<<",\"origin_argument\":";vectorJson(o,origin);o<<",\"muzzle_argument\":";vectorJson(o,muzzle);
  o<<",\"target_argument\":";vectorJson(o,target);o<<",\"driveby_argument\":";vectorJson(o,driveBy);
  o<<",\"target_entity_present\":"<<(targetEntity?"true":"false")<<",\"arg6\":"<<(arg6?"true":"false")<<",\"muzzle_flag\":"<<(flash?"true":"false")<<',';
  o<<"\"caller\":";callerJson(o,caller);o<<",\"fp_state\":";fpJson(o);o<<',';
  captureState(o,ped);if(aimRequested){o<<",\"aiming_state\":";aimingJson(o,ped,targetEntity,target);}
  if(taskRequested||dispatchRequested||updateRequested){o<<",\"lifecycle_thread\":"<<GetCurrentThreadId()<<",\"lifecycle_scopes\":";lifecycleScopes(o);o<<",\"dispatch_same_weapon\":";boolJson(o,dispatchScope!=0&&dispatchWeapon!=0,dispatchWeapon==reinterpret_cast<uintptr_t>(weapon));}
  o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}}
 ShotScope scope(local?id:0);
 const bool result=originalFire(weapon,firing,origin,muzzle,targetEntity,target,driveBy,arg6,flash);
 if(local&&id){try{std::ostringstream o;o<<std::setprecision(9)<<"{\"event\":\"fire_return\",\"shot\":"<<id<<",\"result\":"<<(result?"true":"false")<<",\"tick\":"<<GetTickCount64()<<',';captureState(o,ped);o<<'}';queueFrame(o.str());}catch(...){++dropped;}}
 return result;
}
// SDK signature: CWorld::ProcessLineOfSight, cdecl, 0x56BA00 on the 1.0 US family.
// We record all nested calls in the local FireInstantHit scope, not a presumed final ray.
using LosFn=bool(__cdecl*)(const Vec3*,const Vec3*,void*,void**,bool,bool,bool,bool,bool,bool,bool,bool);
static LosFn originalLos=nullptr;
static bool __cdecl recordLos(const Vec3* start,const Vec3* end,void* col,void** entity,
 bool buildings,bool vehicles,bool peds,bool objects,bool dummies,bool seeThrough,bool cameraIgnore,bool shootThrough){
 void* const collisionCaller=_ReturnAddress();
 const auto collisionThread=GetCurrentThreadId();
 const auto id=activeShot; const auto ray=id?++nextRay:0;
 if(id){try{
  std::ostringstream o;o<<std::setprecision(9)<<"{\"event\":\"ray_entry\",\"shot\":"<<id<<",\"ray\":"<<ray<<",\"tick\":"<<GetTickCount64()<<",\"start\":";
  vectorJson(o,start);o<<",\"end\":";vectorJson(o,end);
  unsigned flags=unsigned(buildings)|(unsigned(vehicles)<<1)|(unsigned(peds)<<2)|(unsigned(objects)<<3)|(unsigned(dummies)<<4)|(unsigned(seeThrough)<<5)|(unsigned(cameraIgnore)<<6)|(unsigned(shootThrough)<<7);
  o<<",\"flags\":"<<flags<<",\"collision_schema\":296,\"collision_thread\":"<<collisionThread<<",\"collision_caller\":";callerJson(o,collisionCaller);
  o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}}
 const bool result=originalLos(start,end,col,entity,buildings,vehicles,peds,objects,dummies,seeThrough,cameraIgnore,shootThrough);
 if(id){try{
  std::ostringstream o;o<<std::setprecision(9)<<"{\"event\":\"ray_return\",\"shot\":"<<id<<",\"ray\":"<<ray<<",\"tick\":"<<GetTickCount64()<<",\"result\":"<<(result?"true":"false")<<",\"point\":";
  if(result)vectorJson(o,reinterpret_cast<const Vec3*>(col));else o<<"null";
  o<<",\"collision_schema\":296,\"collision_thread\":"<<collisionThread<<",\"collision_caller\":";callerJson(o,collisionCaller);
  o<<",\"collision_entity_present\":";
  if(result&&entity)presenceJson(o,reinterpret_cast<uintptr_t>(entity));else o<<"null";
  o<<'}';queueFrame(o.str());
 }catch(...){++dropped;}}
 return result;
}
// On the pinned disk fingerprint, the first .text starts at RVA 0x1000/file 0x400.
// Match the complete candidate entry sample to the loaded game before installing.
// This is a compatibility gate, NOT verification against independently trusted code.
static bool diskSite(uintptr_t va,std::array<unsigned char,64>& bytes){
 wchar_t path[32768]{};auto n=GetModuleFileNameW(nullptr,path,32768);
 if(!n||n>=32768||va<0x401000||va+bytes.size()>0x401000+4546048)return false;
 std::ifstream f(std::filesystem::path(path),std::ios::binary);
 f.seekg(static_cast<std::streamoff>(va-0x401000+0x400));
 return bool(f.read(reinterpret_cast<char*>(bytes.data()),static_cast<std::streamsize>(bytes.size())));
}
static void tryRays(){
 if(!raysRequested)return;
 const auto site=gameAddress(0x56BA00);
 std::array<unsigned char,64> disk{},live{};
 if(!diskSite(0x56BA00,disk)||!get(site,live)||disk!=live){recordStatus("RAY_REFUSED_LIVE_ENTRY_MISMATCH");return;}
 // Do not layer our detour on an obvious existing jump or unreadable/empty stub.
 if(disk[0]==0xE9||disk[0]==0xEB||disk[0]==0xCC||disk[0]==0x00||disk[0]==0xFF){recordStatus("RAY_REFUSED_ENTRY_SHAPE");return;}
 if(MH_CreateHook(reinterpret_cast<void*>(site),reinterpret_cast<void*>(&recordLos),reinterpret_cast<void**>(&originalLos))!=MH_OK){recordStatus("RAY_MINHOOK_CREATE_FAILED");return;}
 if(MH_EnableHook(reinterpret_cast<void*>(site))!=MH_OK){MH_RemoveHook(reinterpret_cast<void*>(site));recordStatus("RAY_MINHOOK_ENABLE_FAILED");return;}
 raysEnabled=true;recordStatus("RAY_RECORDER_ENABLED");
}
// Diagnostic site snapshots: never exclude our own patches or assert trust.
static constexpr uintptr_t siteAddresses[]={0x73FB10,0x514970,0x742300,0x741C00,0x6859A0,0x56BA00,0x743C60,0x73B380};
static constexpr const char* siteNames[]={"fire_instant_hit","camera_projection","fire","first_person","player_weapon_task","world_los","weapon_info","range_multiplier"};
static void recordDiskSites(){
 for(unsigned i=0;i<8;++i){std::array<unsigned char,64> b{};if(diskSite(siteAddresses[i],b))diskHashes[i]=hash(b.data(),static_cast<ULONG>(b.size()));}
}
static void recordSites(){
 if(!fireEnabled)return;
 try{
  std::ostringstream o;o<<"{\"event\":\"site_integrity\",\"tick\":"<<GetTickCount64()<<",\"fire_hook\":true,\"ray_hook\":"<<(raysEnabled?"true":"false")<<",\"sites\":{";
  for(unsigned i=0;i<8;++i){std::array<unsigned char,64> b{};if(i)o<<',';o<<'"'<<siteNames[i]<<"\":";
   if(get(gameAddress(siteAddresses[i]),b)){auto d=hash(b.data(),static_cast<ULONG>(b.size()));o<<'"'<<d<<'"';}else o<<"null";}
  o<<"},\"disk_sites\":{";
  for(unsigned i=0;i<8;++i){if(i)o<<',';o<<'"'<<siteNames[i]<<"\":";if(isHex(diskHashes[i]))o<<'"'<<diskHashes[i]<<'"';else o<<"null";}
  o<<"}}";queueFrame(o.str());
 }catch(...){++dropped;}
}
static bool tryExtraHook(uintptr_t va,void* detour,void** original,const char* name){
 auto site=gameAddress(va);std::array<unsigned char,64> disk{},live{};
 if(!diskSite(va,disk)||!get(site,live)||disk!=live||disk[0]==0xE9||disk[0]==0xEB||disk[0]==0xCC||disk[0]==0||disk[0]==0xFF){recordStatus(std::string(name)+"_REFUSED_ENTRY");return false;}
 if(MH_CreateHook(reinterpret_cast<void*>(site),detour,original)!=MH_OK){recordStatus(std::string(name)+"_CREATE_FAILED");return false;}
 if(MH_EnableHook(reinterpret_cast<void*>(site))!=MH_OK){MH_RemoveHook(reinterpret_cast<void*>(site));recordStatus(std::string(name)+"_ENABLE_FAILED");return false;}
 recordStatus(std::string(name)+"_ENABLED");return true;
}
static void tryRecorder(){
 if(!recorderAllowed||recorderAttempted||!GetModuleHandleW(L"samp.dll")||!localPed())return;
 recorderAttempted=true;
 wchar_t sampPath[32768]{};auto pathLen=GetModuleFileNameW(GetModuleHandleW(L"samp.dll"),sampPath,32768);
 if(!pathLen||pathLen>=32768||fileDigest(sampPath)!=expectedSamp){recordStatus("REFUSED_LOADED_SAMP_FINGERPRINT");return;}
 auto site=reinterpret_cast<void*>(gameAddress(0x73FB10));unsigned char current[sizeof(expectedFire)]{};
 if(!get(reinterpret_cast<uintptr_t>(site),current)||std::memcmp(current,expectedFire,sizeof(current))){recordStatus("REFUSED_LIVE_ENTRY_MISMATCH");return;}
 // This modifies only the verified entry in this explicitly opted-in game.
 if(MH_Initialize()!=MH_OK){recordStatus("MINHOOK_INIT_FAILED");return;}
 if(MH_CreateHook(site,reinterpret_cast<void*>(&recordFire),reinterpret_cast<void**>(&originalFire))!=MH_OK){recordStatus("MINHOOK_CREATE_FAILED");return;}
 if(MH_EnableHook(site)!=MH_OK){recordStatus("MINHOOK_ENABLE_FAILED");return;}
 fireEnabled=true;recordStatus("FIRE_ENTRY_RECORDER_ENABLED");if(aimRequested)recordStatus("AIMING_STATE_RECORDER_ENABLED");tryRays();
 if(infoRequested){
  tryExtraHook(0x743C60,reinterpret_cast<void*>(&recordInfo),reinterpret_cast<void**>(&originalInfo),"WEAPON_INFO_RECORDER");
  tryExtraHook(0x73B380,reinterpret_cast<void*>(&recordRange),reinterpret_cast<void**>(&originalRange),"RANGE_MULTIPLIER_RECORDER");
 }
 if(taskRequested)tryExtraHook(0x62A380,reinterpret_cast<void*>(&recordTaskProcess),reinterpret_cast<void**>(&originalTaskProcess),"V22_TASK_RECORDER");
 if(dispatchRequested)tryExtraHook(0x742300,reinterpret_cast<void*>(&recordDispatch),reinterpret_cast<void**>(&originalDispatch),"V22_DISPATCH_RECORDER");
 if(updateRequested)tryExtraHook(0x73DB40,reinterpret_cast<void*>(&recordWeaponUpdate),reinterpret_cast<void**>(&originalWeaponUpdate),"V22_UPDATE_RECORDER");
}
static void setupRecorder(const std::filesystem::path& dir){
 framePath=dir/L"ShotGuard-frames.jsonl";
 if(!std::filesystem::exists(dir/L"ShotGuard-record.enable"))return;
 raysRequested=std::filesystem::exists(dir/L"ShotGuard-rays.enable");
 infoRequested=std::filesystem::exists(dir/L"ShotGuard-info.enable");
 aimRequested=std::filesystem::exists(dir/L"ShotGuard-aim.enable");
 taskRequested=std::filesystem::exists(dir/L"ShotGuard-task.enable");
 dispatchRequested=std::filesystem::exists(dir/L"ShotGuard-dispatch.enable");
 updateRequested=std::filesystem::exists(dir/L"ShotGuard-update.enable");
 recordStatus("START_BUILD_CHECK");
 wchar_t exe[32768]{};auto n=GetModuleFileNameW(nullptr,exe,32768);
 if(!n||n>=32768||fileDigest(exe)!=expectedGame||fileDigest(std::filesystem::path(exe).parent_path()/L"samp.dll")!=expectedSamp){recordStatus("REFUSED_DISK_FINGERPRINT");return;}
 recordDiskSites();recorderAllowed=true;recordStatus("WAITING_FOR_LOCAL_PED");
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
#include "NativeLiveWin.h"
// Dedicated disk writer: no heartbeat socket operations or game-memory reads.
// Module is pinned by worker before this thread is launched.
static DWORD WINAPI frameWriter(LPVOID){
 for(;;){flushFrames();Sleep(flushIntervalMs);}
}
static DWORD WINAPI worker(LPVOID){
 wchar_t path[32768]{};auto n=GetModuleFileNameW(selfModule,path,32768);if(!n||n>=32768)return 0;
 diagnosticPath=std::filesystem::path(path).parent_path()/L"ShotGuard-diagnostic.log";
 std::ifstream f(std::filesystem::path(path).parent_path()/L"ShotGuard.token");std::string token;f>>token;if(!isHex(token))return 0;
 WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 0;
 // Pin this voluntary module for the lifetime of the process to avoid unloading
 // code while the worker is active. The game process exit stops the thread.
 HMODULE pin=nullptr;GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,reinterpret_cast<LPCWSTR>(&worker),&pin);
 const auto dir=std::filesystem::path(path).parent_path();
 // Check before setupRecorder writes the startup record. Do not silently upload old bytes.
 const bool nativeRequested=std::filesystem::exists(dir/L"ShotGuard-v26_2.enable");
 const bool freshNative=nativeRequested&&!std::filesystem::exists(dir/L"ShotGuard-frames.jsonl")&&!std::filesystem::exists(dir/L"ShotGuard-v26_2.stop");
 setupRecorder(dir);
 bool writerAttempted=false,writerStarted=false;
 for(;;){
  tryRecorder();
  // Start only after tryRecorder has completed all hook status writes.
  if(recorderAllowed&&recorderAttempted&&!writerAttempted){
   writerAttempted=true;
   HANDLE writer=CreateThread(nullptr,0,frameWriter,nullptr,0,nullptr);
   if(writer){writerStarted=true;CloseHandle(writer);recordStatus("V22_1_INDEPENDENT_WRITER_ENABLED");
    if(nativeRequested){
     if(!freshNative)recordStatus("V26_2_NATIVE_REFUSED_STALE_SOURCE");
     else if(!fireEnabled)recordStatus("V26_2_NATIVE_REFUSED_FIRE_HOOK");
     else {HANDLE live=CreateThread(nullptr,0,native_live::run,nullptr,0,nullptr);if(live)CloseHandle(live);else recordStatus("V26_2_NATIVE_THREAD_FAILED");}
    }
   }
   else recordStatus("V22_1_WRITER_START_FAILED");
  }
  if(recorderAllowed){recordSites();if(!writerStarted)flushFrames();}
  heartbeat(token);Sleep(2000);
 }
}
BOOL WINAPI DllMain(HINSTANCE instance,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH){selfModule=instance;DisableThreadLibraryCalls(instance);HANDLE thread=CreateThread(nullptr,0,worker,nullptr,0,nullptr);if(thread)CloseHandle(thread);}return TRUE;}
