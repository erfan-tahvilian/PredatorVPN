// SPDX-License-Identifier: GPL-3.0-or-later
// Protected Windows guard journal candidate. No WFP calls; never enables rules.
// Only the elevated application/helper may access this fixed machine-wide store.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#include <fcntl.h>
#include <cstdio>
#include <vector>
#include <array>
#include <cstring>
#include <cstdint>
#include <string>
#pragma comment(lib,"advapi32.lib")

namespace {
constexpr DWORD Limit=32768, Missing=0xffffffff;
constexpr wchar_t KeyName[]=L"SOFTWARE\\PredatorVPN.Guard.v1";
constexpr wchar_t ValueName[]=L"Session";
constexpr wchar_t MutexName[]=L"Global\\PredatorVPN.Guard.Journal.v1";
constexpr wchar_t SessionMutexName[]=L"Global\\PredatorVPN.Guard.Session.v1";
struct Failure { const char* stage; DWORD code; };
void check(DWORD c,const char* s){if(c!=ERROR_SUCCESS)throw Failure{s,c};}
void require(bool ok,const char* s){if(!ok)throw Failure{s,ERROR_INVALID_DATA};}
struct Handle { HANDLE h=nullptr; ~Handle(){if(h)CloseHandle(h);} };
struct Key { HKEY h=nullptr; ~Key(){if(h)RegCloseKey(h);} };
struct Local { HLOCAL p=nullptr; ~Local(){if(p)LocalFree(p);} };
struct Descriptor {
 Local data; SECURITY_ATTRIBUTES attributes{};
 explicit Descriptor(const wchar_t* sddl){
  PSECURITY_DESCRIPTOR sd=nullptr;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,nullptr))throw Failure{"descriptor",GetLastError()};
  data.p=sd;attributes={sizeof(attributes),sd,FALSE};
 }
};
bool wellKnown(PSID sid,WELL_KNOWN_SID_TYPE type){return sid&&IsValidSid(sid)&&IsWellKnownSid(sid,type);}
bool trustedOwner(PSID sid){return wellKnown(sid,WinBuiltinAdministratorsSid)||wellKnown(sid,WinLocalSystemSid);}
bool exactAcl(PSID owner,PACL acl,PSECURITY_DESCRIPTOR sd,DWORD access){
 SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;
 if(!trustedOwner(owner)||!acl||!IsValidAcl(acl)||!GetSecurityDescriptorControl(sd,&control,&revision)||
    !(control&SE_DACL_PROTECTED)||acl->AceCount!=2)return false;
 bool system=false,admins=false;
 for(DWORD i=0;i<acl->AceCount;i++){
  void* ptr=nullptr;if(!GetAce(acl,i,&ptr)||!ptr)return false;
  auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(ptr);
  if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceFlags!=0||
     ace->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE)||ace->Mask!=access)return false;
  PSID sid=&ace->SidStart;
  if(wellKnown(sid,WinLocalSystemSid)&&!system)system=true;
  else if(wellKnown(sid,WinBuiltinAdministratorsSid)&&!admins)admins=true;
  else return false;
 }
 return system&&admins;
}
void verifyAcl(HANDLE h,SE_OBJECT_TYPE kind,DWORD mask){
 PSID owner=nullptr;PACL acl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
 check(GetSecurityInfo(h,kind,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&acl,nullptr,&sd),"read ACL");
 Local hold;hold.p=sd;
 require(exactAcl(owner,acl,sd,mask),"untrusted guard ACL");
}
void requireElevated(){
 Handle token;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))throw Failure{"token",GetLastError()};
 TOKEN_ELEVATION elevation{};DWORD bytes=0;
 if(!GetTokenInformation(token.h,TokenElevation,&elevation,sizeof(elevation),&bytes))throw Failure{"elevation",GetLastError()};
 require(elevation.TokenIsElevated!=0,"elevated token required");
}
struct Lock {
 Handle mutex;bool held=false;
 explicit Lock(const wchar_t* name=MutexName,DWORD timeout=5000){
  Descriptor sd(L"O:BAG:BAD:P(A;;0x001f0001;;;SY)(A;;0x001f0001;;;BA)");
  mutex.h=CreateMutexExW(&sd.attributes,name,0,MUTEX_ALL_ACCESS);
  if(!mutex.h)throw Failure{"journal mutex",GetLastError()};
  verifyAcl(mutex.h,SE_KERNEL_OBJECT,MUTEX_ALL_ACCESS);
  DWORD result=WaitForSingleObject(mutex.h,timeout);
  if(result==WAIT_TIMEOUT)throw Failure{"journal busy",ERROR_BUSY};
  if(result!=WAIT_OBJECT_0&&result!=WAIT_ABANDONED)throw Failure{"journal mutex wait",result==WAIT_FAILED?GetLastError():ERROR_INVALID_DATA};
  held=true;
 }
 ~Lock(){if(held)ReleaseMutex(mutex.h);}
};
void openKey(Key& key,bool create){
 constexpr REGSAM access=KEY_QUERY_VALUE|KEY_SET_VALUE|READ_CONTROL|KEY_WOW64_64KEY;
 LONG result=RegOpenKeyExW(HKEY_LOCAL_MACHINE,KeyName,REG_OPTION_OPEN_LINK,access,&key.h);
 if(result==ERROR_FILE_NOT_FOUND&&!create)return;
 if(result==ERROR_FILE_NOT_FOUND){
  Descriptor sd(L"O:BAG:BAD:P(A;;0x000f003f;;;SY)(A;;0x000f003f;;;BA)");
  DWORD disposition=0;
  check(RegCreateKeyExW(HKEY_LOCAL_MACHINE,KeyName,0,nullptr,REG_OPTION_NON_VOLATILE,access,&sd.attributes,&key.h,&disposition),"create journal");
 }
 else check(result,"open journal");
 verifyAcl(key.h,SE_REGISTRY_KEY,KEY_ALL_ACCESS);
 // Refuse a registry symbolic link even if it happens to have a trusted owner.
 DWORD type=0,size=0;result=RegQueryValueExW(key.h,L"SymbolicLinkValue",nullptr,&type,nullptr,&size);
 require(result==ERROR_FILE_NOT_FOUND,"registry link or unexpected value");
}
struct State { bool missing=true; std::vector<unsigned char> data; };
bool same(const State& a,const State& b){return a.missing==b.missing&&a.data==b.data;}
State read(Key& key){
 if(!key.h)return {};
 DWORD size=0,type=0;LONG result=RegQueryValueExW(key.h,ValueName,nullptr,&type,nullptr,&size);
 if(result==ERROR_FILE_NOT_FOUND)return {};
 check(result,"read journal length");
 require(type==REG_BINARY&&size>0&&size<=Limit,"invalid journal size or type");
 State s{false,std::vector<unsigned char>(size)};DWORD actual=size;
 check(RegQueryValueExW(key.h,ValueName,nullptr,&type,s.data.data(),&actual),"read journal");
 require(type==REG_BINARY&&actual==size,"journal changed");
 return s;
}
void write(Key& key,const State& next){
 require(!next.missing&&!next.data.empty()&&next.data.size()<=Limit,"invalid next record");
 check(RegSetValueExW(key.h,ValueName,0,REG_BINARY,next.data.data(),static_cast<DWORD>(next.data.size())),"write journal");
 check(RegFlushKey(key.h),"flush journal");
 require(same(read(key),next),"journal write readback");
}
// Service maintenance may erase only the canonical empty record, never
// a retained/pending policy. The watchdog separately proves empty WFP
// inventory under the global session lease before invoking this operation.
bool emptyRecord(const State& state){
 constexpr char Empty[]="{\"schema\":1,\"current\":null,\"pending\":null}";
 return state.missing||(state.data.size()==sizeof(Empty)-1&&memcmp(state.data.data(),Empty,sizeof(Empty)-1)==0);
}
void clearEmpty(Key& key){
 const State state=read(key);
 require(emptyRecord(state),"retained guard journal");
 if(state.missing)return;
 check(RegDeleteValueW(key.h,ValueName),"clear empty journal");
 check(RegFlushKey(key.h),"flush empty journal");
 require(read(key).missing,"empty journal removal unconfirmed");
}
bool validFrameLength(DWORD size,bool allowMissing){return (allowMissing&&size==Missing)||(size>0&&size<=Limit);}
DWORD inputLength(){std::array<unsigned char,4> b{};require(std::fread(b.data(),1,4,stdin)==4,"truncated frame");return DWORD(b[0])|(DWORD(b[1])<<8)|(DWORD(b[2])<<16)|(DWORD(b[3])<<24);}
State inputRecord(bool allowMissing){
 DWORD n=inputLength();require(validFrameLength(n,allowMissing),"record frame length");
 if(n==Missing)return {};
 State s{false,std::vector<unsigned char>(n)};
 require(std::fread(s.data.data(),1,n,stdin)==n,"truncated record");
 return s;
}
void output(const State& s){
 if(!s.missing)require(std::fwrite(s.data.data(),1,s.data.size(),stdout)==s.data.size(),"write response");
 require(std::fflush(stdout)==0,"flush response");
}
// Read-only service configuration check. It cannot register, start, stop,
// or reconfigure SCM services. The watchdog has its own protected-path checks.
struct ScHandle { SC_HANDLE h=nullptr;~ScHandle(){if(h)CloseServiceHandle(h);} };
bool runningWatchdog(){
 wchar_t file[32768]{};DWORD len=GetModuleFileNameW(nullptr,file,32768);
 require(len>0&&len<32768,"guard service image path");
 std::wstring name(file,len);auto sep=name.rfind(L'\\');
 require(sep!=std::wstring::npos,"guard service directory");
 const std::wstring image=name.substr(0,sep+1)+L"predator-guard-watchdog.exe";
 ScHandle scm;scm.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
 if(!scm.h)throw Failure{"service manager",GetLastError()};
 ScHandle service;service.h=OpenServiceW(scm.h,L"PredatorVPNGuard",SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS|READ_CONTROL);
 if(!service.h)throw Failure{"watchdog service unavailable",GetLastError()};
 DWORD needed=0;
 QueryServiceConfigW(service.h,nullptr,0,&needed);
 require(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&needed>0&&needed<=65536,"service configuration length");
 std::vector<unsigned char> data(needed);
 auto* config=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(data.data());
 if(!QueryServiceConfigW(service.h,config,needed,&needed))throw Failure{"service configuration",GetLastError()};
 const std::wstring path=config->lpBinaryPathName?config->lpBinaryPathName:L"";
 const std::wstring user=config->lpServiceStartName?config->lpServiceStartName:L"";
 require(config->dwServiceType==SERVICE_WIN32_OWN_PROCESS&&config->dwStartType==SERVICE_AUTO_START&&
   (_wcsicmp(user.c_str(),L"LocalSystem")==0||_wcsicmp(user.c_str(),L"NT AUTHORITY\\SYSTEM")==0)&&
   ((image.find_first_of(L" \t")==std::wstring::npos&&_wcsicmp(path.c_str(),image.c_str())==0)||_wcsicmp(path.c_str(),(L"\""+image+L"\"").c_str())==0),"unexpected watchdog service configuration");
 // A service executable path is not a trusted privilege boundary if an
 // ordinary user can rewrite, stop, delete or reconfigure the service.
 DWORD sdBytes=0;
 QueryServiceObjectSecurity(service.h,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,0,&sdBytes);
 require(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&sdBytes>0&&sdBytes<=65536,"service ACL length");
 std::vector<unsigned char> security(sdBytes);
 auto* sd=reinterpret_cast<PSECURITY_DESCRIPTOR>(security.data());
 if(!QueryServiceObjectSecurity(service.h,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,sd,sdBytes,&sdBytes))
  throw Failure{"service ACL",GetLastError()};
 PSID owner=nullptr;PACL acl=nullptr;BOOL present=FALSE,defaulted=FALSE;
 require(GetSecurityDescriptorOwner(sd,&owner,&defaulted)&&trustedOwner(owner)&&
  GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted)&&present&&acl&&IsValidAcl(acl)&&acl->AceCount<=128,"service owner or ACL");
 const DWORD danger=SERVICE_CHANGE_CONFIG|SERVICE_STOP|SERVICE_PAUSE_CONTINUE|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
 for(DWORD i=0;i<acl->AceCount;i++){
  void* ptr=nullptr;require(GetAce(acl,i,&ptr)&&ptr,"service ACE");
  auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(ptr);
  if(ace->Header.AceFlags&INHERIT_ONLY_ACE)continue;
  if(ace->Header.AceType==ACCESS_DENIED_ACE_TYPE)continue;
  require(ace->Header.AceType==ACCESS_ALLOWED_ACE_TYPE&&ace->Header.AceSize>=sizeof(ACCESS_ALLOWED_ACE),"unsupported service ACE");
  PSID sid=&ace->SidStart;
  require(IsValidSid(sid)&&(trustedOwner(sid)||!(ace->Mask&danger)),"service writable by untrusted principal");
 }
 bool bfe=false;
 if(config->lpDependencies)for(const wchar_t* item=config->lpDependencies;*item;item+=wcslen(item)+1)if(_wcsicmp(item,L"BFE")==0)bfe=true;
 require(bfe,"missing BFE service dependency");
 SERVICE_STATUS_PROCESS status{};DWORD bytes=0;
 if(!QueryServiceStatusEx(service.h,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE*>(&status),sizeof(status),&bytes))throw Failure{"service status",GetLastError()};
 if(status.dwCurrentState!=SERVICE_RUNNING||!status.dwProcessId)return false;
 Handle process;process.h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,status.dwProcessId);
 if(!process.h)throw Failure{"watchdog process identity",GetLastError()};
 wchar_t actual[32768]{};DWORD actualLen=32768;
 if(!QueryFullProcessImageNameW(process.h,0,actual,&actualLen))throw Failure{"watchdog running image",GetLastError()};
 require(actualLen>0&&actualLen<32768&&_wcsicmp(actual,image.c_str())==0,"running watchdog image mismatch");
 return true;
}
int selfTest(){
 unsigned count=0;auto pass=[&](bool v){require(v,"fixture");++count;};
 Descriptor sd(L"O:BAG:BAD:P(A;;0x000f003f;;;SY)(A;;0x000f003f;;;BA)");
 PSID owner=nullptr;PACL acl=nullptr;BOOL flag=FALSE,defaulted=FALSE;
 auto* desc=static_cast<PSECURITY_DESCRIPTOR>(sd.data.p);
 pass(GetSecurityDescriptorOwner(desc,&owner,&defaulted)!=FALSE);
 pass(GetSecurityDescriptorDacl(desc,&flag,&acl,&defaulted)!=FALSE&&flag);
 pass(exactAcl(owner,acl,desc,KEY_ALL_ACCESS));
 pass(!exactAcl(owner,acl,desc,MUTEX_ALL_ACCESS));
 Descriptor bad(L"O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BU)");
 desc=static_cast<PSECURITY_DESCRIPTOR>(bad.data.p);
 pass(GetSecurityDescriptorOwner(desc,&owner,&defaulted)!=FALSE&&GetSecurityDescriptorDacl(desc,&flag,&acl,&defaulted)!=FALSE);
 pass(!exactAcl(owner,acl,desc,KEY_ALL_ACCESS));
 pass(validFrameLength(Missing,true)&&!validFrameLength(Missing,false));
 pass(validFrameLength(1,false)&&validFrameLength(Limit,false)&&!validFrameLength(0,false)&&!validFrameLength(Limit+1,false));
 State a{false,{1,2}},b{false,{1,2}},c{false,{1,3}};
 pass(same(a,b)&&!same(a,c)&&!same(a,State{})&&same(State{},State{}));
 const char empty[]="{\"schema\":1,\"current\":null,\"pending\":null}";
 State clean{false,std::vector<unsigned char>(empty,empty+sizeof(empty)-1)};
 pass(emptyRecord(clean)&&emptyRecord(State{}));
 pass(!emptyRecord(a));clean.data.push_back(' ');pass(!emptyRecord(clean));
 std::printf("PASS protected journal fixtures (%u assertions); no registry or firewall mutation\n",count);return 0;
}
}
int wmain(int argc,wchar_t** argv){
 try{
  if(argc==2&&std::wcscmp(argv[1],L"self-test")==0)return selfTest();
  if(argc==2&&std::wcscmp(argv[1],L"service-check")==0){requireElevated();require(runningWatchdog(),"watchdog not running");std::puts("PredatorGuardService1");return 0;}
  if(argc!=2)return 2;
  const bool lease=std::wcscmp(argv[1],L"lease")==0,tryLease=std::wcscmp(argv[1],L"lease-try")==0;
  const bool clear=std::wcscmp(argv[1],L"clear-empty")==0;
  if(!lease&&!tryLease&&!clear&&std::wcscmp(argv[1],L"load")&&std::wcscmp(argv[1],L"cas"))return 2;
  requireElevated();
  require(_setmode(_fileno(stdin),_O_BINARY)!=-1&&_setmode(_fileno(stdout),_O_BINARY)!=-1,"binary transport");
  if(lease||tryLease){
   // A parent owns the session while it keeps this private stdin pipe open.
   // EOF on process loss releases the mutex automatically; no firewall
   // operation can be executed by the lease holder itself.
   Lock lock(SessionMutexName,tryLease?0:5000);
   require(std::fputs("READY\n",stdout)>=0&&std::fflush(stdout)==0,"lease acknowledgement");
   require(std::fgetc(stdin)==EOF&&!std::ferror(stdin),"unexpected lease input");
   return 0;
  }
  if(clear){Lock lock;Key key;openKey(key,false);clearEmpty(key);std::puts("PredatorGuardJournalEmpty1");return 0;}
  if(std::wcscmp(argv[1],L"load")==0){
   Lock lock;Key key;openKey(key,false);output(read(key));return 0;
  }
  // Read the bounded request before acquiring the machine-wide lock.
  const State previous=inputRecord(true),next=inputRecord(false);
  require(std::fgetc(stdin)==EOF&&!std::ferror(stdin),"unexpected trailing input");
  Lock lock;Key key;openKey(key,false);
  require(same(read(key),previous),"stale journal compare-and-swap");
  if(!key.h)openKey(key,true);
  require(same(read(key),previous),"journal changed before write");
  write(key,next);
  require(std::fputs("OK",stdout)>=0&&std::fflush(stdout)==0,"write acknowledgement");return 0;
 }catch(const Failure& e){std::fprintf(stderr,"Guard journal failed at %s (0x%08lx)\n",e.stage,(unsigned long)e.code);return e.code==ERROR_BUSY?3:1;}
 catch(...){std::fputs("Guard journal failed\n",stderr);return 1;}
}
