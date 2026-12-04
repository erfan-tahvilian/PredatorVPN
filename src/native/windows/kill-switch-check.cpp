// SPDX-License-Identifier: GPL-3.0-or-later
// Native WFP candidate. Default build is transaction-check only: it never commits.
// Release integration requires independent packet tests, owned-interface
// verification, endpoint renewal, and crash/startup recovery.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>
#include <array>
#include <algorithm>
#include <bcrypt.h>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"iphlpapi.lib")
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"bcrypt.lib")
struct Failure { const char* stage; DWORD code; };
static void check(DWORD value,const char* stage){if(value)throw Failure{stage,value};}
struct Engine {
 HANDLE handle=nullptr;
 bool transaction=false;
 Engine(){FWPM_SESSION0 session{};session.txnWaitTimeoutInMSec=3000;
  check(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&handle),"open");}
 ~Engine(){if(transaction)FwpmTransactionAbort0(handle);if(handle)FwpmEngineClose0(handle);}
 void begin(){check(FwpmTransactionBegin0(handle,0),"begin");transaction=true;}
 void abort(){check(FwpmTransactionAbort0(handle),"abort");transaction=false;}
#if defined(PREDATOR_LAB_ENFORCEMENT) || defined(PREDATOR_GUARD_SERVICE_CANDIDATE)
 void commit(){check(FwpmTransactionCommit0(handle),"commit");transaction=false;}
#endif
};
// Alias alone is not proof of tunnel ownership. Validate the dual-stack
// address configuration and pin the GUID in the isolated lab. Engine
// attestation and packet-path testing remain production prerequisites.
static NET_LUID tunnelIdentity(const wchar_t* alias,const GUID* expected=nullptr,GUID* attested=nullptr){
 if(!alias||std::wstring(alias)!=L"FoxVPN")throw Failure{"tunnel alias",ERROR_INVALID_PARAMETER};
 NET_LUID luid{};check(ConvertInterfaceAliasToLuid(alias,&luid),"interface");
 MIB_IF_ROW2 row{};row.InterfaceLuid=luid;
 check(GetIfEntry2(&row),"interface metadata");
 if(row.InterfaceAndOperStatusFlags.HardwareInterface||row.OperStatus!=IfOperStatusUp||
    row.Type==IF_TYPE_SOFTWARE_LOOPBACK||std::wstring(row.Alias)!=alias||
    IsEqualGUID(row.InterfaceGuid,GUID_NULL))throw Failure{"tunnel interface metadata",ERROR_INVALID_DATA};
 if(expected&&!IsEqualGUID(row.InterfaceGuid,*expected))throw Failure{"tunnel GUID mismatch",ERROR_INVALID_DATA};
 MIB_UNICASTIPADDRESS_TABLE* table=nullptr;
 check(GetUnicastIpAddressTable(AF_UNSPEC,&table),"interface address metadata");
 bool v4=false,v6=false;
 IN_ADDR a4{};IN6_ADDR a6{};
 InetPtonW(AF_INET,L"172.29.0.1",&a4);InetPtonW(AF_INET6,L"fdfe:dcba:9876::1",&a6);
 if(table){
  for(ULONG i=0;i<table->NumEntries;i++){
   const auto& item=table->Table[i];
   if(item.InterfaceLuid.Value!=luid.Value||item.DadState!=IpDadStatePreferred)continue;
   if(item.Address.si_family==AF_INET&&item.OnLinkPrefixLength==30&&item.Address.Ipv4.sin_addr.S_un.S_addr==a4.S_un.S_addr)v4=true;
   if(item.Address.si_family==AF_INET6&&item.OnLinkPrefixLength==126&&memcmp(&item.Address.Ipv6.sin6_addr,&a6,sizeof(a6))==0)v6=true;
  }
  FreeMibTable(table);
 }
 if(!v4||!v6)throw Failure{"tunnel addresses or prefixes",ERROR_INVALID_DATA};
 if(attested)*attested=row.InterfaceGuid;
 return luid;
}
static int inspectTunnel(){
 try{(void)tunnelIdentity(L"FoxVPN");std::puts("PASS candidate interface alias, metadata and dual-stack addresses; engine ownership not certified");return 0;}
 catch(const Failure& e){std::printf("Tunnel identity preflight failed at %s (0x%08lx); read-only\n",e.stage,(unsigned long)e.code);return 1;}
}
struct Peer {int family; UINT8 protocol; UINT16 port; UINT32 ip4; FWP_BYTE_ARRAY16 ip6;};
static Peer parse(const std::wstring& value){
 auto first=value.find(L','),last=value.rfind(L',');
 if(first==std::wstring::npos||first==last)throw Failure{"peer syntax",ERROR_INVALID_PARAMETER};
 auto proto=value.substr(0,first),ip=value.substr(first+1,last-first-1),port=value.substr(last+1);
 if((proto!=L"tcp"&&proto!=L"udp")||port.empty()||port.size()>5||port.find_first_not_of(L"0123456789")!=std::wstring::npos)throw Failure{"peer syntax",ERROR_INVALID_PARAMETER};
 unsigned long n=std::stoul(port);if(n==0||n>65535)throw Failure{"port",ERROR_INVALID_PARAMETER};
 Peer p{};p.protocol=static_cast<UINT8>(proto==L"tcp"?IPPROTO_TCP:IPPROTO_UDP);p.port=(UINT16)n;
 IN_ADDR a{};IN6_ADDR a6{};
 if(InetPtonW(AF_INET,ip.c_str(),&a)==1){
  p.family=AF_INET;p.ip4=ntohl(a.S_un.S_addr);
  unsigned x=p.ip4>>24,y=(p.ip4>>16)&255;
  if(x==0||x==10||x==127||x>=224||(x==169&&y==254)||(x==172&&y>=16&&y<=31)||(x==192&&y==168)||(x==100&&y>=64&&y<=127))throw Failure{"nonpublic peer",ERROR_INVALID_PARAMETER};
 }else if(InetPtonW(AF_INET6,ip.c_str(),&a6)==1){
  p.family=AF_INET6;
  if((a6.u.Byte[0]&0xe0)!=0x20)throw Failure{"nonpublic peer",ERROR_INVALID_PARAMETER};
  memcpy(p.ip6.byteArray16,a6.u.Byte,16);
 }else throw Failure{"numeric peer",ERROR_INVALID_PARAMETER};
 return p;
}
static FWPM_FILTER_CONDITION0 u8(const GUID& field,UINT8 v){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT8;c.conditionValue.uint8=v;return c;}
static FWPM_FILTER_CONDITION0 u16(const GUID& field,UINT16 v){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT16;c.conditionValue.uint16=v;return c;}
static FWPM_FILTER_CONDITION0 u32(const GUID& field,UINT32 v){FWPM_FILTER_CONDITION0 c{};c.fieldKey=field;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_UINT32;c.conditionValue.uint32=v;return c;}
static FWPM_FILTER_CONDITION0 addr(Peer& peer){
 if(peer.family==AF_INET)return u32(FWPM_CONDITION_IP_REMOTE_ADDRESS,peer.ip4);
 FWPM_FILTER_CONDITION0 c{};c.fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c.matchType=FWP_MATCH_EQUAL;c.conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c.conditionValue.byteArray16=&peer.ip6;return c;
}
// Exact comparison of the supported condition types. Fail closed if WFP
// normalizes a value into an unsupported shape. Never accept mere rule count
// or display-name equality as evidence of a matching policy.
static bool conditionMatches(const FWPM_FILTER_CONDITION0& a,const FWPM_FILTER_CONDITION0& b){
 if(!IsEqualGUID(a.fieldKey,b.fieldKey)||a.matchType!=b.matchType||a.conditionValue.type!=b.conditionValue.type)return false;
 const auto& x=a.conditionValue;const auto& y=b.conditionValue;
 switch(x.type){
 case FWP_UINT8:return x.uint8==y.uint8;
 case FWP_UINT16:return x.uint16==y.uint16;
 case FWP_UINT32:return x.uint32==y.uint32;
 case FWP_UINT64:return x.uint64&&y.uint64&&*x.uint64==*y.uint64;
 case FWP_BYTE_ARRAY16_TYPE:return x.byteArray16&&y.byteArray16&&memcmp(x.byteArray16->byteArray16,y.byteArray16->byteArray16,16)==0;
 case FWP_BYTE_BLOB_TYPE:
  return x.byteBlob&&y.byteBlob&&x.byteBlob->size==y.byteBlob->size&&
   (x.byteBlob->size==0||(x.byteBlob->data&&y.byteBlob->data&&memcmp(x.byteBlob->data,y.byteBlob->data,x.byteBlob->size)==0));
 default:return false;
 }
}
static bool filterMatches(const FWPM_FILTER0& expected,const FWPM_FILTER0& actual){
 if(!IsEqualGUID(expected.layerKey,actual.layerKey)||!IsEqualGUID(expected.subLayerKey,actual.subLayerKey)||
    expected.action.type!=actual.action.type||expected.flags!=actual.flags||
    expected.weight.type!=FWP_UINT8||actual.weight.type!=FWP_UINT8||
    expected.weight.uint8!=actual.weight.uint8||expected.numFilterConditions!=actual.numFilterConditions)return false;
 const auto n=expected.numFilterConditions;
 if(n&&(!expected.filterCondition||!actual.filterCondition))return false;
 std::vector<bool> used(n,false);
 for(UINT32 i=0;i<n;i++){
  bool found=false;
  for(UINT32 j=0;j<n;j++)if(!used[j]&&conditionMatches(expected.filterCondition[i],actual.filterCondition[j])){used[j]=true;found=true;break;}
  if(!found)return false;
 }
 return true;
}
// Canonical, bounded binary metadata used only inside this native helper.
using Bytes=std::vector<BYTE>;
static void append(Bytes& b,const void* ptr,size_t n){
 if(n>65536||b.size()+n>1048576||(!ptr&&n))throw Failure{"manifest bounds",ERROR_INVALID_DATA};
 if(n){const auto* c=static_cast<const BYTE*>(ptr);b.insert(b.end(),c,c+n);}
}
template<class T>static void field(Bytes& b,const T& v){append(b,&v,sizeof(v));}
static Bytes canonicalCondition(const FWPM_FILTER_CONDITION0& c){
 Bytes out;field(out,c.fieldKey);field(out,c.matchType);field(out,c.conditionValue.type);
 const auto& v=c.conditionValue;
 switch(v.type){
 case FWP_UINT8:field(out,v.uint8);break;
 case FWP_UINT16:field(out,v.uint16);break;
 case FWP_UINT32:field(out,v.uint32);break;
 case FWP_UINT64:if(!v.uint64)throw Failure{"condition value",ERROR_INVALID_DATA};field(out,*v.uint64);break;
 case FWP_BYTE_ARRAY16_TYPE:if(!v.byteArray16)throw Failure{"condition value",ERROR_INVALID_DATA};append(out,v.byteArray16->byteArray16,16);break;
 case FWP_BYTE_BLOB_TYPE:
  if(!v.byteBlob||v.byteBlob->size>16384)throw Failure{"condition blob",ERROR_INVALID_DATA};
  field(out,v.byteBlob->size);append(out,v.byteBlob->data,v.byteBlob->size);break;
 default:throw Failure{"unsupported condition",ERROR_INVALID_DATA};
 }
 return out;
}
static Bytes canonicalFilter(const FWPM_FILTER0& f){
 if(f.weight.type!=FWP_UINT8||f.numFilterConditions>16||(f.numFilterConditions&&!f.filterCondition)||
    (f.action.type!=FWP_ACTION_PERMIT&&f.action.type!=FWP_ACTION_BLOCK))throw Failure{"filter metadata",ERROR_INVALID_DATA};
 Bytes out;field(out,f.filterKey);field(out,f.layerKey);field(out,f.subLayerKey);field(out,f.flags);field(out,f.action.type);
 field(out,f.weight.uint8);field(out,f.numFilterConditions);
 std::vector<Bytes> conditions;
 for(UINT32 i=0;i<f.numFilterConditions;i++)conditions.push_back(canonicalCondition(f.filterCondition[i]));
 std::sort(conditions.begin(),conditions.end());
 for(const auto& c:conditions){field(out,static_cast<UINT32>(c.size()));append(out,c.data(),c.size());}
 return out;
}
static std::array<BYTE,32> sha256(const Bytes& data){
 BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;
 std::array<BYTE,32> result{};
 if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)throw Failure{"SHA256 provider",ERROR_INVALID_DATA};
 NTSTATUS st=BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0);
 if(st>=0)st=BCryptHashData(hash,const_cast<BYTE*>(data.data()),static_cast<ULONG>(data.size()),0);
 if(st>=0)st=BCryptFinishHash(hash,result.data(),static_cast<ULONG>(result.size()),0);
 if(hash)BCryptDestroyHash(hash);BCryptCloseAlgorithmProvider(alg,0);
 if(st<0)throw Failure{"SHA256 manifest",ERROR_INVALID_DATA};
 return result;
}
static GUID filterKey(const GUID& sub,unsigned ordinal){
 if(ordinal>=256)throw Failure{"filter count",ERROR_INVALID_DATA};
 GUID key=sub;key.Data1^=(0x10000u+ordinal);return key;
}
static Bytes manifestRecord(const GUID& sub,std::vector<Bytes> filters){
 if(filters.empty()||filters.size()>256)throw Failure{"manifest count",ERROR_INVALID_DATA};
 std::sort(filters.begin(),filters.end());
 if(std::adjacent_find(filters.begin(),filters.end())!=filters.end())throw Failure{"duplicate filter",ERROR_INVALID_DATA};
 Bytes manifest;field(manifest,sub);field(manifest,static_cast<UINT32>(filters.size()));
 for(const auto& f:filters){field(manifest,static_cast<UINT32>(f.size()));append(manifest,f.data(),f.size());}
 const auto digest=sha256(manifest);
 Bytes record;const char magic[]="PredatorGuardWFP1";
 append(record,magic,sizeof(magic));field(record,static_cast<UINT32>(filters.size()));append(record,digest.data(),digest.size());
 return record;
}
static bool recordMatches(const FWP_BYTE_BLOB& actual,const Bytes& expected){
 return actual.size==expected.size()&&actual.data&&memcmp(actual.data,expected.data(),expected.size())==0;
}
static FWPM_FILTER0 makeFilter(const GUID& layer,const GUID& sub,FWP_ACTION_TYPE action,UINT8 weight,std::vector<FWPM_FILTER_CONDITION0>& cond,bool persistent,unsigned ordinal){
 FWPM_FILTER0 f{};f.filterKey=filterKey(sub,ordinal);f.displayData.name=const_cast<wchar_t*>(L"Predator VPN guard candidate");
 f.layerKey=layer;f.subLayerKey=sub;f.action.type=action;f.weight.type=FWP_UINT8;f.weight.uint8=weight;
 f.flags=(action==FWP_ACTION_BLOCK?FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT:0)|(persistent?FWPM_FILTER_FLAG_PERSISTENT:0);
 f.numFilterConditions=(UINT32)cond.size();f.filterCondition=cond.empty()?nullptr:cond.data();return f;
}
static void add(Engine& engine,FWPM_FILTER0& f){
 UINT64 id=0;check(FwpmFilterAdd0(engine.handle,&f,nullptr,&id),"filter add");
 FWPM_FILTER0* actual=nullptr;
 check(FwpmFilterGetById0(engine.handle,id,&actual),"filter readback");
 bool matches=false;
 try{matches=actual&&IsEqualGUID(f.filterKey,actual->filterKey)&&filterMatches(f,*actual);}catch(...){FwpmFreeMemory0(reinterpret_cast<void**>(&actual));throw;}
 FwpmFreeMemory0(reinterpret_cast<void**>(&actual));
 if(!matches)throw Failure{"filter readback mismatch",ERROR_INVALID_DATA};
}

struct AppIds {
 std::vector<FWP_BYTE_BLOB*> ids;
 explicit AppIds(std::wstring root){
  if(root.size()<3||root[1]!=L':'||root[2]!=L'\\'||root.find(L"..")!=std::wstring::npos)throw Failure{"installed app path",ERROR_INVALID_PARAMETER};
  try{
   for(const auto* relative:{L"\\Predator VPN.exe",L"\\resources\\engine\\fox-h3.exe"}){
    auto file=root+relative;DWORD attrs=GetFileAttributesW(file.c_str());
    if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))throw Failure{"installed app identity",ERROR_FILE_NOT_FOUND};
    FWP_BYTE_BLOB* id=nullptr;check(FwpmGetAppIdFromFileName0(file.c_str(),&id),"application id");ids.push_back(id);
   }
  }catch(...){clear();throw;}
 }
 void clear(){for(auto*& id:ids)FwpmFreeMemory0(reinterpret_cast<void**>(&id));ids.clear();}
 ~AppIds(){clear();}
 AppIds(const AppIds&)=delete;AppIds& operator=(const AppIds&)=delete;
};

template<class Consumer>static unsigned eachRule(const GUID& sub,UINT64 luid,std::vector<Peer>& peers,AppIds& apps,bool persistent,Consumer consume,bool tunnelAllowed=true){
 unsigned count=0;
 auto emit=[&](const GUID& layer,FWP_ACTION_TYPE action,UINT8 weight,std::vector<FWPM_FILTER_CONDITION0> cond){
  auto f=makeFilter(layer,sub,action,weight,cond,persistent,count);
  consume(f);count++;
 };
 // ALE restricts new connections; outbound transport also catches existing
 // TCP/UDP flows. Neither is claimed to cover every forwarding/raw path.
 for(bool ipv6:{false,true}){
  for(bool ale:{false,true}){
   const GUID& layer=ipv6?(ale?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_OUTBOUND_TRANSPORT_V6):(ale?FWPM_LAYER_ALE_AUTH_CONNECT_V4:FWPM_LAYER_OUTBOUND_TRANSPORT_V4);
   auto loop=u32(FWPM_CONDITION_FLAGS,FWP_CONDITION_FLAG_IS_LOOPBACK);loop.matchType=FWP_MATCH_FLAGS_ALL_SET;
   emit(layer,FWP_ACTION_PERMIT,15,{loop});
   FWPM_FILTER_CONDITION0 tun{};tun.fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;tun.matchType=FWP_MATCH_EQUAL;tun.conditionValue.type=FWP_UINT64;tun.conditionValue.uint64=&luid;
   if(tunnelAllowed)emit(layer,FWP_ACTION_PERMIT,14,{tun});
   for(auto& peer:peers)if((peer.family==AF_INET6)==ipv6){
    std::vector<FWPM_FILTER_CONDITION0> cond={addr(peer),u8(FWPM_CONDITION_IP_PROTOCOL,peer.protocol),u16(FWPM_CONDITION_IP_REMOTE_PORT,peer.port)};
    if(ale){for(auto* id:apps.ids){auto scoped=cond;FWPM_FILTER_CONDITION0 app{};app.fieldKey=FWPM_CONDITION_ALE_APP_ID;app.matchType=FWP_MATCH_EQUAL;app.conditionValue.type=FWP_BYTE_BLOB_TYPE;app.conditionValue.byteBlob=id;scoped.push_back(app);emit(layer,FWP_ACTION_PERMIT,13,scoped);}}
    else{emit(layer,FWP_ACTION_PERMIT,13,cond);}
   }
   Peer dhcp=parse(ipv6?L"udp,2001:4860::1,547":L"udp,1.2.3.4,67");
   if(ipv6){IN6_ADDR a{};InetPtonW(AF_INET6,L"ff02::1:2",&a);memcpy(dhcp.ip6.byteArray16,a.u.Byte,16);}
   else dhcp.ip4=0xffffffff;
   emit(layer,FWP_ACTION_PERMIT,12,{addr(dhcp),u8(FWPM_CONDITION_IP_PROTOCOL,IPPROTO_UDP),u16(FWPM_CONDITION_IP_LOCAL_PORT,ipv6?546:68),u16(FWPM_CONDITION_IP_REMOTE_PORT,ipv6?547:67)});
   // NDP exceptions are limited to three IPv6 control message types. WFP
   // ICMP field semantics and destination scoping need native packet validation.
   if(ipv6&&!ale)for(UINT16 type:std::array<UINT16,3>{133,135,136}){
    emit(layer,FWP_ACTION_PERMIT,11,{u8(FWPM_CONDITION_IP_PROTOCOL,IPPROTO_ICMPV6),u16(FWPM_CONDITION_IP_LOCAL_PORT,type)});
   }
   emit(layer,FWP_ACTION_BLOCK,0,{});
  }
 }
 return count;
}


// The persistent sublayer's providerData holds an exact set commitment.
// Sublayer + all filters are committed atomically, so a failed transaction
// cannot publish a successful ownership record. No external journal or GUI
// may authorize deletion based on names or count alone.
static unsigned stage(Engine& engine,const GUID& sub,UINT64 luid,std::vector<Peer>& peers,AppIds& apps,bool persistent,bool tunnelAllowed=true){
 std::vector<Bytes> planned;
 eachRule(sub,luid,peers,apps,persistent,[&](const FWPM_FILTER0& f){planned.push_back(canonicalFilter(f));},tunnelAllowed);
 auto record=manifestRecord(sub,planned);
 FWPM_SUBLAYER0 s{};s.subLayerKey=sub;s.displayData.name=const_cast<wchar_t*>(L"Predator VPN guard check");
 s.weight=0xE000;s.flags=persistent?FWPM_SUBLAYER_FLAG_PERSISTENT:0;
 s.providerData.size=static_cast<UINT32>(record.size());s.providerData.data=record.data();
 check(FwpmSubLayerAdd0(engine.handle,&s,nullptr),"sublayer add");
 FWPM_SUBLAYER0* actual=nullptr;check(FwpmSubLayerGetByKey0(engine.handle,&sub,&actual),"sublayer readback");
 bool ok=actual&&IsEqualGUID(actual->subLayerKey,sub)&&actual->flags==s.flags&&actual->weight==s.weight&&recordMatches(actual->providerData,record);
 FwpmFreeMemory0(reinterpret_cast<void**>(&actual));
 if(!ok)throw Failure{"sublayer manifest mismatch",ERROR_INVALID_DATA};
 return eachRule(sub,luid,peers,apps,persistent,[&](FWPM_FILTER0& f){add(engine,f);},tunnelAllowed);
}

#if defined(PREDATOR_LAB_ENFORCEMENT) || defined(PREDATOR_GUARD_SERVICE_CANDIDATE)
// Lab-only enforcement path. Never compile this flag into the distributed
// application until native packet tests and privileged recovery are approved.
// A random 96-bit owner token is mapped into a dedicated sublayer GUID.
static GUID ownerKey(const std::wstring& token){
 if(token.size()!=24||token.find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)throw Failure{"owner",ERROR_INVALID_PARAMETER};
 GUID id{};id.Data1=0x9de4517b;id.Data2=(USHORT)std::stoul(token.substr(0,4),nullptr,16);id.Data3=(USHORT)std::stoul(token.substr(4,4),nullptr,16);
 for(size_t i=0;i<8;i++)id.Data4[i]=(UCHAR)std::stoul(token.substr(8+2*i,2),nullptr,16);
 return id;
}
// Read the entire owned sublayer and require the exact durable manifest.
// A missing, old-format, extra, or changed filter is unknown, never removable
// automatically. The caller needs an independent recovery console.
static bool inspectOwned(Engine& e,const GUID& sub,std::vector<UINT64>& ids,const Bytes* expected=nullptr,Bytes* observed=nullptr){
 FWPM_SUBLAYER0* layer=nullptr;DWORD code=FwpmSubLayerGetByKey0(e.handle,&sub,&layer);
 if(code==FWP_E_SUBLAYER_NOT_FOUND)return false;
 check(code,"owned sublayer lookup");
 Bytes record;
 try{
  if(!layer||!IsEqualGUID(layer->subLayerKey,sub)||!layer->displayData.name||
    std::wstring(layer->displayData.name)!=L"Predator VPN guard check"||
    layer->flags!=FWPM_SUBLAYER_FLAG_PERSISTENT||layer->weight!=0xE000||
    layer->providerKey||layer->providerData.size!=sizeof("PredatorGuardWFP1")+4+32)
   throw Failure{"owner manifest missing or invalid",ERROR_ACCESS_DENIED};
  append(record,layer->providerData.data,layer->providerData.size);
  // A self-consistent durable manifest is not sufficient to resume a
  // requested policy. Check the independently reconstructed rule set.
  if(expected&&record!=*expected)throw Failure{"requested policy manifest mismatch",ERROR_ACCESS_DENIED};
 }catch(...){FwpmFreeMemory0(reinterpret_cast<void**>(&layer));throw;}
 FwpmFreeMemory0(reinterpret_cast<void**>(&layer));
 HANDLE enumeration=nullptr;
 check(FwpmFilterCreateEnumHandle0(e.handle,nullptr,&enumeration),"enumeration");
 std::vector<Bytes> filters;
 try{
  for(;;){
   FWPM_FILTER0** entries=nullptr;UINT32 count=0;
   check(FwpmFilterEnum0(e.handle,enumeration,128,&entries,&count),"filter enumeration");
   try{
    for(UINT32 i=0;i<count;i++)if(IsEqualGUID(entries[i]->subLayerKey,sub)){
     const auto& f=*entries[i];
     if(!f.displayData.name||std::wstring(f.displayData.name)!=L"Predator VPN guard candidate"||
       f.providerKey||f.providerData.size||!(f.flags&FWPM_FILTER_FLAG_PERSISTENT)||filters.size()>=256)
      throw Failure{"foreign filter in owned sublayer",ERROR_ACCESS_DENIED};
     filters.push_back(canonicalFilter(f));ids.push_back(f.filterId);
    }
   }catch(...){FwpmFreeMemory0(reinterpret_cast<void**>(&entries));throw;}
   FwpmFreeMemory0(reinterpret_cast<void**>(&entries));if(count<128)break;
  }
 }catch(...){FwpmFilterDestroyEnumHandle0(e.handle,enumeration);throw;}
 check(FwpmFilterDestroyEnumHandle0(e.handle,enumeration),"enumeration close");
 if(record!=manifestRecord(sub,filters))throw Failure{"owned filter manifest mismatch",ERROR_ACCESS_DENIED};
 if(observed)*observed=record;
 return true;
}
static void removeOwned(Engine& e,const GUID& sub){
 std::vector<UINT64> ids;
 if(!inspectOwned(e,sub,ids))return;
 for(UINT64 id:ids)check(FwpmFilterDeleteById0(e.handle,id),"owned filter removal");
 check(FwpmSubLayerDeleteByKey0(e.handle,&sub),"owned sublayer removal");
}
static int lab(int argc,wchar_t** argv){
 try{
  const auto operation=std::wstring(argv[1]);const GUID sub=ownerKey(argv[2]);
  if(argc<4||std::wstring(argv[3])!=L"--isolated-host")throw Failure{"isolated lab confirmation",ERROR_INVALID_PARAMETER};
  if(operation==L"lab-status"){
   if(argc!=4)throw Failure{"arguments",ERROR_INVALID_PARAMETER};
   Engine e;e.begin();std::vector<UINT64> ids;bool present=inspectOwned(e,sub,ids);e.abort();
   std::puts(present?"Owned manifest matches; protection not certified":"Owned sublayer absent");return 0;
  }
  if(operation==L"lab-remove"){
   if(argc!=4)throw Failure{"arguments",ERROR_INVALID_PARAMETER};
   Engine e;e.begin();removeOwned(e,sub);e.commit();std::puts("Lab-owned policy removed");return 0;
  }
  if(operation==L"lab-identify"){
   if(argc!=5)throw Failure{"identity arguments",ERROR_INVALID_PARAMETER};
   GUID guid{};const auto luid=tunnelIdentity(argv[4],nullptr,&guid);
   wchar_t text[40]{};
   if(!luid.Value||StringFromGUID2(guid,text,40)!=39)throw Failure{"identity encoding",ERROR_INVALID_DATA};
   std::wprintf(L"%ls %llu\n",text,static_cast<unsigned long long>(luid.Value));return 0;
  }
  const bool bootstrap=operation==L"lab-arm-bootstrap"||operation==L"lab-verify-bootstrap"||operation==L"lab-remove-bootstrap";
  const bool attaching=operation==L"lab-attach",recovering=operation==L"lab-recover-bootstrap";
  const bool detaching=operation==L"lab-detach"||recovering;
  if(argc<8||argc>24||std::wstring(argv[4])!=L"FoxVPN")throw Failure{"tunnel identity",ERROR_INVALID_PARAMETER};
  int peerStart=7;UINT64 recordedLuid=0;
  if(std::wstring(argv[7]).rfind(L"--luid=",0)==0){
   const auto number=std::wstring(argv[7]).substr(7);
   if(number.empty()||number.size()>20||number[0]==L'0'||number.find_first_not_of(L"0123456789")!=std::wstring::npos)
    throw Failure{"recorded LUID",ERROR_INVALID_PARAMETER};
   recordedLuid=std::stoull(number);if(!recordedLuid)throw Failure{"recorded LUID",ERROR_INVALID_PARAMETER};
   peerStart++;
  }
  if(argc-peerStart<1||argc-peerStart>16||(bootstrap&&recordedLuid)||(recovering&&!recordedLuid))
   throw Failure{"guard peer or recovery arguments",ERROR_INVALID_PARAMETER};
  NET_LUID luid{};bool liveTunnel=false;
  if(bootstrap){
   if(std::wstring(argv[5])!=L"-")throw Failure{"bootstrap has no tunnel identity",ERROR_INVALID_PARAMETER};
  }else{
   GUID expected{};
   if(FAILED(CLSIDFromString(argv[5],&expected))||IsEqualGUID(expected,GUID_NULL))throw Failure{"tunnel GUID",ERROR_INVALID_PARAMETER};
   if(operation==L"lab-phase"||recovering){
    // For crash recovery, an old LUID is only used to reconstruct the exact
    // previously committed manifest. It never authorizes a new tunnel permit.
    // Recovery can only remove that permit and replace it with bootstrap rules.
    if(recordedLuid)luid.Value=recordedLuid;
    else if(!recovering)try{luid=tunnelIdentity(argv[4],&expected);liveTunnel=true;}catch(const Failure&){}
   }else{
    luid=tunnelIdentity(argv[4],&expected);liveTunnel=true;
    if(recordedLuid&&recordedLuid!=luid.Value)throw Failure{"tunnel LUID mismatch",ERROR_INVALID_DATA};
   }
  }
  std::vector<Peer> peers;for(int i=peerStart;i<argc;i++)peers.push_back(parse(argv[i]));AppIds apps(argv[6]);
  auto requestedRecord=[&](bool withTunnel){
   std::vector<Bytes> planned;
   eachRule(sub,withTunnel?luid.Value:0,peers,apps,true,[&](const FWPM_FILTER0& f){planned.push_back(canonicalFilter(f));},withTunnel);
   return manifestRecord(sub,planned);
  };
  const bool targetTunnel=!bootstrap&&!detaching;
  const auto expectedRecord=requestedRecord(targetTunnel);
  Engine e;e.begin();
  if(operation==L"lab-phase"){
   Bytes observed;std::vector<UINT64> ids;
   const bool present=inspectOwned(e,sub,ids,nullptr,&observed);
   const char* phase=!present?"absent":observed==requestedRecord(false)?"bootstrap":(liveTunnel||recordedLuid)&&observed==requestedRecord(true)?"tunnel":"unknown";
   e.abort();std::puts(phase);return 0;
  }
  if(operation==L"lab-verify"||operation==L"lab-verify-bootstrap"){
   std::vector<UINT64> ids;bool present=inspectOwned(e,sub,ids,&expectedRecord);e.abort();
   std::puts(present?"Requested policy matches; protection not certified":"Owned sublayer absent");return 0;
  }
  if(operation==L"lab-remove-bootstrap"||operation==L"lab-remove-tunnel"){
   // Verify the exact requested manifest and delete in the same transaction.
   // An owner token alone is not sufficient authority for this adapter path.
   std::vector<UINT64> ids;
   if(inspectOwned(e,sub,ids,&expectedRecord)){
    for(UINT64 id:ids)check(FwpmFilterDeleteById0(e.handle,id),"verified filter removal");
    check(FwpmSubLayerDeleteByKey0(e.handle,&sub),"verified sublayer removal");
   }
   e.commit();
   std::puts("Requested policy removed");return 0;
  }
  if(attaching||detaching){
   // Verify the exact previous phase and replace it in one WFP transaction.
   // If any operation fails the original filters remain committed.
   const auto before=requestedRecord(!targetTunnel);
   std::vector<UINT64> ids;
   if(!inspectOwned(e,sub,ids,&before))throw Failure{"previous guard phase missing",ERROR_INVALID_DATA};
   removeOwned(e,sub);
  }else if(operation!=L"lab-arm"&&operation!=L"lab-arm-bootstrap")throw Failure{"lab action",ERROR_INVALID_PARAMETER};
  unsigned count=stage(e,sub,targetTunnel?luid.Value:0,peers,apps,true,targetTunnel);
  std::vector<UINT64> ids;if(!inspectOwned(e,sub,ids,&expectedRecord)||ids.size()!=count)throw Failure{"staged ownership readback",ERROR_INVALID_DATA};
  e.commit();
  std::printf("Lab policy installed (%u filters); independent traffic validation required\n",count);return 0;
 }catch(const Failure& e){std::printf("Lab operation failed at %s (0x%08lx)\n",e.stage,(unsigned long)e.code);return 1;}
 catch(...){std::puts("Lab operation failed");return 1;}
}
#endif


static std::string ownerToken(const GUID& id);
static bool namespaceOwner(const FWPM_SUBLAYER0& layer);
// Fixture-only metadata comparison, no Engine creation or system mutation.
static int fixtureReadback(){
 auto a=u8(FWPM_CONDITION_IP_PROTOCOL,IPPROTO_TCP);
 auto b=u16(FWPM_CONDITION_IP_REMOTE_PORT,443);
 UINT64 luid=1234,other=1235;
 FWPM_FILTER_CONDITION0 tun{};tun.fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;tun.matchType=FWP_MATCH_EQUAL;tun.conditionValue.type=FWP_UINT64;tun.conditionValue.uint64=&luid;
 BYTE bytes[]={1,2,3},altered[]={1,2,4};FWP_BYTE_BLOB blob{3,bytes},different{3,altered};
 FWPM_FILTER_CONDITION0 app{};app.fieldKey=FWPM_CONDITION_ALE_APP_ID;app.matchType=FWP_MATCH_EQUAL;app.conditionValue.type=FWP_BYTE_BLOB_TYPE;app.conditionValue.byteBlob=&blob;
 std::array<FWPM_FILTER_CONDITION0,4> first{a,b,tun,app},second{app,tun,b,a};
 FWPM_FILTER0 f{};f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.action.type=FWP_ACTION_PERMIT;
 f.weight.type=FWP_UINT8;f.weight.uint8=13;f.numFilterConditions=4;f.filterCondition=first.data();
 FWPM_FILTER0 g=f;g.filterCondition=second.data();
 unsigned passed=0;
 auto verify=[&](bool v){if(v)passed++;return v;};
 if(!verify(filterMatches(f,g)))return 1;
 g.action.type=FWP_ACTION_BLOCK;if(!verify(!filterMatches(f,g)))return 1;g=f;g.filterCondition=second.data();
 g.weight.uint8=12;if(!verify(!filterMatches(f,g)))return 1;g.weight.uint8=13;
 g.flags=FWPM_FILTER_FLAG_PERSISTENT;if(!verify(!filterMatches(f,g)))return 1;g.flags=0;
 second[2].conditionValue.uint16=444;if(!verify(!filterMatches(f,g)))return 1;second[2]=b;
 second[1].conditionValue.uint64=&other;if(!verify(!filterMatches(f,g)))return 1;second[1]=tun;
 second[0].conditionValue.byteBlob=&different;if(!verify(!filterMatches(f,g)))return 1;second[0]=app;
 second[0]=second[3];if(!verify(!filterMatches(f,g)))return 1;second[0]=app;
 g.numFilterConditions=3;if(!verify(!filterMatches(f,g)))return 1;
 g.numFilterConditions=4;g.filterCondition=nullptr;if(!verify(!filterMatches(f,g)))return 1;
 // Fingerprints bind keys, actions, flags, all conditions and the owner.
 f.filterKey=filterKey(f.subLayerKey,0);g=f;g.filterCondition=second.data();
 const auto fbytes=canonicalFilter(f);
 if(!verify(fbytes==canonicalFilter(g)))return 1;
 g.filterKey=filterKey(f.subLayerKey,1);const auto gbytes=canonicalFilter(g);
 const auto record=manifestRecord(f.subLayerKey,{fbytes,gbytes});
 if(!verify(record==manifestRecord(f.subLayerKey,{gbytes,fbytes})))return 1;
 if(!verify(record!=manifestRecord(f.subLayerKey,{fbytes})))return 1;
 g.flags=FWPM_FILTER_FLAG_PERSISTENT;
 if(!verify(record!=manifestRecord(f.subLayerKey,{fbytes,canonicalFilter(g)})))return 1;
 g.flags=0;second[2].conditionValue.uint16=444;
 if(!verify(record!=manifestRecord(f.subLayerKey,{fbytes,canonicalFilter(g)})))return 1;
 second[2]=b;GUID differentOwner=f.subLayerKey;differentOwner.Data4[0]=1;
 if(!verify(record!=manifestRecord(differentOwner,{fbytes,gbytes})))return 1;
 bool rejected=false;try{(void)manifestRecord(f.subLayerKey,{fbytes,fbytes});}catch(const Failure&){rejected=true;}
 if(!verify(rejected))return 1;
 GUID ns{0x9de4517b,0x1234,0xabcd,{0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef}};
 FWPM_SUBLAYER0 layer{};layer.subLayerKey=ns;
 if(!verify(namespaceOwner(layer)&&ownerToken(ns)=="1234abcd0123456789abcdef"))return 1;
 layer.subLayerKey=GUID_NULL;layer.displayData.name=const_cast<wchar_t*>(L"Predator VPN guard check");
 if(!verify(!namespaceOwner(layer)))return 1;
 layer.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;if(!verify(namespaceOwner(layer)))return 1;
 std::printf("PASS WFP filter and ownership manifest fixtures (%u assertions); no native rules applied\n",passed);return 0;
}

// Read-only namespace inventory. A matching namespace or name is a warning,
// not deletion authority. Full manifest verification is still required.
static bool namespaceOwner(const FWPM_SUBLAYER0& layer){
 return layer.subLayerKey.Data1==0x9de4517b ||
   (layer.displayData.name&&std::wstring(layer.displayData.name)==L"Predator VPN guard check"&&
    (layer.flags&FWPM_SUBLAYER_FLAG_PERSISTENT));
}
static std::string ownerToken(const GUID& id){
 if(id.Data1!=0x9de4517b)throw Failure{"foreign guard identity",ERROR_INVALID_DATA};
 char result[25]{};
 std::snprintf(result,sizeof(result),"%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
   (unsigned)id.Data2,(unsigned)id.Data3,(unsigned)id.Data4[0],(unsigned)id.Data4[1],
   (unsigned)id.Data4[2],(unsigned)id.Data4[3],(unsigned)id.Data4[4],
   (unsigned)id.Data4[5],(unsigned)id.Data4[6],(unsigned)id.Data4[7]);
 return result;
}
static int inspectOwners(){
 try{
  Engine e;e.begin();HANDLE enumeration=nullptr;
  check(FwpmSubLayerCreateEnumHandle0(e.handle,nullptr,&enumeration),"sublayer inventory");
  std::vector<std::string> owners;unsigned examined=0;
  try{
   for(;;){
    FWPM_SUBLAYER0** entries=nullptr;UINT32 count=0;
    check(FwpmSubLayerEnum0(e.handle,enumeration,128,&entries,&count),"sublayer inventory read");
    try{
     if(count&&!entries)throw Failure{"invalid sublayer inventory",ERROR_INVALID_DATA};
     for(UINT32 i=0;i<count;i++){
      if(!entries[i]||++examined>8192)throw Failure{"sublayer inventory limit",ERROR_INVALID_DATA};
      const auto& layer=*entries[i];if(!namespaceOwner(layer))continue;
      if(layer.subLayerKey.Data1!=0x9de4517b||
         !layer.displayData.name||std::wstring(layer.displayData.name)!=L"Predator VPN guard check"||
         layer.flags!=FWPM_SUBLAYER_FLAG_PERSISTENT||layer.weight!=0xE000||layer.providerKey||
         !layer.providerData.data||layer.providerData.size!=sizeof("PredatorGuardWFP1")+4+32||
         memcmp(layer.providerData.data,"PredatorGuardWFP1",sizeof("PredatorGuardWFP1"))!=0||
         owners.size()>=16)throw Failure{"unknown guard namespace",ERROR_INVALID_DATA};
      owners.push_back(ownerToken(layer.subLayerKey));
     }
    }catch(...){FwpmFreeMemory0(reinterpret_cast<void**>(&entries));throw;}
    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));if(count<128)break;
   }
  }catch(...){FwpmSubLayerDestroyEnumHandle0(e.handle,enumeration);throw;}
  check(FwpmSubLayerDestroyEnumHandle0(e.handle,enumeration),"sublayer inventory close");
  std::sort(owners.begin(),owners.end());
  if(std::adjacent_find(owners.begin(),owners.end())!=owners.end())throw Failure{"duplicate guard owner",ERROR_INVALID_DATA};
  e.abort();
  std::puts("PredatorGuardOwners1");for(const auto& owner:owners)std::puts(owner.c_str());
  return 0;
 }catch(const Failure& e){std::fprintf(stderr,"Guard inventory failed at %s (0x%08lx)\n",e.stage,(unsigned long)e.code);return 1;}
 catch(...){std::fputs("Guard inventory unavailable\n",stderr);return 1;}
}
static int inspectLayers(){
 try{
  Engine engine;unsigned count=0;
  for(const GUID& key:{FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,FWPM_LAYER_OUTBOUND_TRANSPORT_V6}){
   FWPM_LAYER0* layer=nullptr;check(FwpmLayerGetByKey0(engine.handle,&key,&layer),"read layer metadata");
   bool ok=true;
   for(const GUID& wanted:{FWPM_CONDITION_FLAGS,FWPM_CONDITION_IP_LOCAL_INTERFACE,FWPM_CONDITION_IP_REMOTE_ADDRESS,FWPM_CONDITION_IP_PROTOCOL,FWPM_CONDITION_IP_REMOTE_PORT,FWPM_CONDITION_IP_LOCAL_PORT}){
    bool found=false;for(UINT32 i=0;i<layer->numFields;i++)if(layer->field[i].fieldKey&&IsEqualGUID(*layer->field[i].fieldKey,wanted)){found=true;break;}
    if(!found)ok=false;
   }
   if(IsEqualGUID(key,FWPM_LAYER_ALE_AUTH_CONNECT_V4)||IsEqualGUID(key,FWPM_LAYER_ALE_AUTH_CONNECT_V6)){
    bool appId=false;for(UINT32 i=0;i<layer->numFields;i++)if(layer->field[i].fieldKey&&IsEqualGUID(*layer->field[i].fieldKey,FWPM_CONDITION_ALE_APP_ID)){appId=true;break;}
    if(!appId)ok=false;
   }
   FwpmFreeMemory0(reinterpret_cast<void**>(&layer));if(!ok)throw Failure{"unsupported filter condition",ERROR_NOT_SUPPORTED};count++;
  }
  std::printf("PASS read-only WFP metadata for %u IPv4/IPv6 ALE and transport layers\n",count);return 0;
 }catch(const Failure& e){std::printf("WFP metadata check failed at %s (0x%08lx)\n",e.stage,(unsigned long)e.code);return 1;}
}

int wmain(int argc,wchar_t** argv){
 if(argc==2&&std::wstring(argv[1])==L"inspect")return inspectLayers();
 if(argc==2&&std::wstring(argv[1])==L"inspect-tunnel")return inspectTunnel();
 if(argc==2&&std::wstring(argv[1])==L"inspect-owned")return inspectOwners();
 if(argc==2&&std::wstring(argv[1])==L"self-test")return fixtureReadback();
 #if defined(PREDATOR_LAB_ENFORCEMENT) || defined(PREDATOR_GUARD_SERVICE_CANDIDATE)
 #ifdef PREDATOR_GUARD_SERVICE_CANDIDATE
 // The candidate service worker accepts only precise manifest operations.
 // No owner-only arm/remove, even for an elevated caller.
 if(argc>=3&&(std::wstring(argv[1])==L"lab-arm"||std::wstring(argv[1])==L"lab-remove"||std::wstring(argv[1])==L"lab-status"))return 2;
 #endif
 if(argc>=3&&(std::wstring(argv[1])==L"lab-arm"||std::wstring(argv[1])==L"lab-remove"||std::wstring(argv[1])==L"lab-status"||std::wstring(argv[1])==L"lab-verify"||std::wstring(argv[1])==L"lab-arm-bootstrap"||std::wstring(argv[1])==L"lab-verify-bootstrap"||std::wstring(argv[1])==L"lab-attach"||std::wstring(argv[1])==L"lab-detach"||std::wstring(argv[1])==L"lab-remove-bootstrap"||std::wstring(argv[1])==L"lab-remove-tunnel"||std::wstring(argv[1])==L"lab-phase"||std::wstring(argv[1])==L"lab-identify"||std::wstring(argv[1])==L"lab-recover-bootstrap"))return lab(argc,argv);
 #endif
 // No live arm/disarm command exists in the default validation executable.
 if(argc<5||argc>20||std::wstring(argv[1])!=L"check"){std::puts("Usage: guard-check check <interface alias> <installed app directory> <protocol,IP,port> ...");return 2;}
 try{
  std::vector<Peer> peers;for(int i=4;i<argc;i++)peers.push_back(parse(argv[i]));AppIds apps(argv[3]);
  NET_LUID luid=tunnelIdentity(argv[2]);
  GUID sub{};if(FAILED(CoCreateGuid(&sub)))throw Failure{"sublayer id",ERROR_GEN_FAILURE};
  Engine engine;engine.begin();unsigned count=stage(engine,sub,luid.Value,peers,apps,false);engine.abort();
  std::printf("PASS WFP transaction staged %u filters; aborted without commit\n",count);return 0;
 }catch(const Failure& e){std::printf("WFP check failed at %s (0x%08lx); no commit\n",e.stage,(unsigned long)e.code);return 1;}
 catch(...){std::puts("WFP validation failed; no commit");return 1;}
}
