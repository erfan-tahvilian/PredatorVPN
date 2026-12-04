#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <cstddef>
#include <cstdio>
// Compile and execute with Microsoft's local x64 SDK first. Compile the same
// field inventory against the ARM64 candidate headers using static assertions.
#ifdef PREDATOR_ABI_ASSERT
#include "wfp-abi-expected.h"
#define SIZE(T) static_assert(sizeof(T)==ABI_SIZE_##T,#T " size");static_assert(alignof(T)==ABI_ALIGN_##T,#T " alignment")
#define FIELD(T,F) static_assert(offsetof(T,F)==ABI_OFFSET_##T##_##F,#T "." #F)
#else
#define SIZE(T) std::printf("#define ABI_SIZE_%s %zu\n#define ABI_ALIGN_%s %zu\n",#T,sizeof(T),#T,alignof(T))
#define FIELD(T,F) std::printf("#define ABI_OFFSET_%s_%s %zu\n",#T,#F,offsetof(T,F))
#endif
int main(){
 SIZE(GUID);SIZE(NET_LUID);SIZE(FWP_BYTE_ARRAY16);
 SIZE(FWP_BYTE_BLOB);FIELD(FWP_BYTE_BLOB,size);FIELD(FWP_BYTE_BLOB,data);
 SIZE(FWP_VALUE0);FIELD(FWP_VALUE0,type);FIELD(FWP_VALUE0,uint64);
 SIZE(FWP_CONDITION_VALUE0);FIELD(FWP_CONDITION_VALUE0,type);FIELD(FWP_CONDITION_VALUE0,uint64);FIELD(FWP_CONDITION_VALUE0,byteBlob);FIELD(FWP_CONDITION_VALUE0,byteArray16);
 SIZE(FWPM_FILTER_CONDITION0);FIELD(FWPM_FILTER_CONDITION0,fieldKey);FIELD(FWPM_FILTER_CONDITION0,matchType);FIELD(FWPM_FILTER_CONDITION0,conditionValue);
 SIZE(FWPM_ACTION0);FIELD(FWPM_ACTION0,type);
 SIZE(FWPM_DISPLAY_DATA0);FIELD(FWPM_DISPLAY_DATA0,name);
 SIZE(FWPM_FILTER0);FIELD(FWPM_FILTER0,filterKey);FIELD(FWPM_FILTER0,displayData);FIELD(FWPM_FILTER0,flags);FIELD(FWPM_FILTER0,providerKey);FIELD(FWPM_FILTER0,providerData);FIELD(FWPM_FILTER0,layerKey);FIELD(FWPM_FILTER0,subLayerKey);FIELD(FWPM_FILTER0,weight);FIELD(FWPM_FILTER0,numFilterConditions);FIELD(FWPM_FILTER0,filterCondition);FIELD(FWPM_FILTER0,action);FIELD(FWPM_FILTER0,filterId);
 SIZE(FWPM_SUBLAYER0);FIELD(FWPM_SUBLAYER0,subLayerKey);FIELD(FWPM_SUBLAYER0,displayData);FIELD(FWPM_SUBLAYER0,flags);FIELD(FWPM_SUBLAYER0,providerKey);FIELD(FWPM_SUBLAYER0,providerData);FIELD(FWPM_SUBLAYER0,weight);
 SIZE(FWPM_SESSION0);FIELD(FWPM_SESSION0,txnWaitTimeoutInMSec);
 SIZE(FWPM_LAYER0);FIELD(FWPM_LAYER0,numFields);FIELD(FWPM_LAYER0,field);
 SIZE(FWPM_FIELD0);FIELD(FWPM_FIELD0,fieldKey);
 SIZE(MIB_IF_ROW2);FIELD(MIB_IF_ROW2,InterfaceLuid);FIELD(MIB_IF_ROW2,InterfaceGuid);FIELD(MIB_IF_ROW2,Alias);FIELD(MIB_IF_ROW2,Type);FIELD(MIB_IF_ROW2,OperStatus);
 SIZE(MIB_UNICASTIPADDRESS_ROW);FIELD(MIB_UNICASTIPADDRESS_ROW,Address);FIELD(MIB_UNICASTIPADDRESS_ROW,InterfaceLuid);FIELD(MIB_UNICASTIPADDRESS_ROW,OnLinkPrefixLength);FIELD(MIB_UNICASTIPADDRESS_ROW,DadState);
 SIZE(MIB_UNICASTIPADDRESS_TABLE);FIELD(MIB_UNICASTIPADDRESS_TABLE,NumEntries);FIELD(MIB_UNICASTIPADDRESS_TABLE,Table);
 SIZE(SOCKADDR_INET);FIELD(SOCKADDR_INET,Ipv4);FIELD(SOCKADDR_INET,Ipv6);
 return 0;
}
