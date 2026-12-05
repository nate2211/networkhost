// Windows read-only, exact PID TCP/UDP inventory. No raw sockets, hooks or packet injection.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <vector>
#include <cstdint>
struct SocketRow {uint32_t family,transport,pid,state,local_port,remote_port;};
extern "C" __declspec(dllexport) unsigned socket_inventory_abi(){return 1;}
extern "C" __declspec(dllexport) int socket_inventory(unsigned pid,SocketRow* out,unsigned cap){
 if(!pid||!out||!cap||cap>4096)return -1;
 unsigned used=0;
 auto add=[&](unsigned f,unsigned t,DWORD owner,DWORD state,DWORD local,DWORD remote){if(owner==pid&&used<cap)out[used++]={f,t,owner,state,ntohs(static_cast<u_short>(local)),ntohs(static_cast<u_short>(remote))};};
 try{
 for(ULONG af: {ULONG(AF_INET),ULONG(AF_INET6)})for(bool tcp:{true,false}){
  auto query=[&](void* p,DWORD* n){return tcp?GetExtendedTcpTable(p,n,FALSE,af,TCP_TABLE_OWNER_PID_ALL,0):GetExtendedUdpTable(p,n,FALSE,af,UDP_TABLE_OWNER_PID,0);};
  DWORD n=0;DWORD rc=query(nullptr,&n);if(rc!=ERROR_INSUFFICIENT_BUFFER||!n||n>32*1024*1024)return -2;
  std::vector<unsigned char> buf(n);rc=query(buf.data(),&n);if(rc!=NO_ERROR)return -3;
  if(tcp&&af==AF_INET){auto* tab=reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());for(DWORD i=0;i<tab->dwNumEntries;++i){auto&r=tab->table[i];add(4,6,r.dwOwningPid,r.dwState,r.dwLocalPort,r.dwRemotePort);}}
  else if(tcp){auto* tab=reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());for(DWORD i=0;i<tab->dwNumEntries;++i){auto&r=tab->table[i];add(6,6,r.dwOwningPid,r.dwState,r.dwLocalPort,r.dwRemotePort);}}
  else if(af==AF_INET){auto* tab=reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());for(DWORD i=0;i<tab->dwNumEntries;++i){auto&r=tab->table[i];add(4,17,r.dwOwningPid,0,r.dwLocalPort,0);}}
  else {auto* tab=reinterpret_cast<MIB_UDP6TABLE_OWNER_PID*>(buf.data());for(DWORD i=0;i<tab->dwNumEntries;++i){auto&r=tab->table[i];add(6,17,r.dwOwningPid,0,r.dwLocalPort,0);}}
 }
 }catch(...){return -4;}
 return static_cast<int>(used);
}
