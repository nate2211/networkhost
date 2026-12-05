// No runtime dependencies, no network IO or payload retention. Caller supplies owned diagnostic frames.
#ifdef _WIN32
#define API extern "C" __declspec(dllexport)
#else
#define API extern "C" __attribute__((visibility("default")))
#endif
static bool digits(const unsigned char* p,unsigned n){for(unsigned i=0;i<n;++i)if(p[i]<'0'||p[i]>'9')return false;return true;}
API unsigned protocol_shape_abi(){return 1;}
// 1 Q.931 over TPKT, 2 ISO8583 header, 3 ACH record, 4 classic PCIe header, 5 SV2 frame (plaintext fixture only).
// SOCKS5 phases are explicit, not inferred from arbitrary TCP payloads.
static bool socks_address(const unsigned char* p,unsigned n){
 if(n<4||p[0]!=5||p[2]!=0)return false;
 unsigned k=0;switch(p[3]){case 1:k=4;break;case 4:k=16;break;case 3:if(n<5||!p[4])return false;k=1u+p[4];break;default:return false;}
 return n==4+k+2;
}
API int protocol_shape(unsigned kind,const unsigned char* p,unsigned n){
 if(!p||!n||n>65536)return -1;
 switch(kind){
 case 1:{if(n<7||p[0]!=3||p[1]!=0||((unsigned(p[2])<<8)|p[3])!=n||p[4]!=8)return -2; unsigned r=p[5];if(r>15||6+r>=n)return -2;return p[6+r]&127;}
 case 2:{if(n<12||!digits(p,4))return -2;unsigned b=(p[4]&128)?16:8;if(n<4+b||(b==16&&(p[12]&128)))return -2;return int(b);}
 case 3:{if(n!=94)return -2;for(unsigned i=0;i<n;++i)if(p[i]<32||p[i]>126)return -2;unsigned c=p[0];return c=='1'||c=='5'||c=='6'||c=='7'||c=='8'||c=='9'?int(c-'0'):-2;}
 case 4:{if(n<4)return -2;unsigned f=p[0]>>5;if(f>3||n!=((f&1)?16u:12u))return -2;return int(p[0]&31);}
 case 5:{if(n<6)return -2;unsigned len=unsigned(p[3])|(unsigned(p[4])<<8)|(unsigned(p[5])<<16);return len==n-6?int(p[2]):-2;}
 case 6: return n>=3&&p[0]==5&&p[1]!=0&&n==2u+p[1]?int(p[1]):-2;
 case 7: return n==2&&p[0]==5?int(p[1]):-2;
 case 8: return socks_address(p,n)&&p[1]>=1&&p[1]<=3?int(p[1]):-2;
 case 9: return socks_address(p,n)&&p[1]<=8?int(p[1]):-2;
 // RFC 1929 structure only. Never copy or return credentials.
 case 10:{if(n<5||p[0]!=1||!p[1])return -2;unsigned k=2u+p[1];return k<n&&p[k]&&n==k+1u+p[k]?0:-2;}
 case 11: return n==2&&p[0]==1?int(p[1]):-2;
 default:return -3;}
}
