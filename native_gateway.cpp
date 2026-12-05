// Native route classifier for the fixed public NativeGateway service.
#if defined(_WIN32)
#define NG_EXPORT extern "C" __declspec(dllexport)
#else
#define NG_EXPORT extern "C" __attribute__((visibility("default")))
#endif
static bool equal(const char* a,const char* b) noexcept {
    if(!a||!b)return false;
    while(*a&&*a==*b){++a;++b;} return *a==*b;
}
NG_EXPORT unsigned ng_abi_version() noexcept {return 2;}
NG_EXPORT int ng_route(const char* method,const char* path) noexcept {
    if(equal(path,"/rpc")) return equal(method,"POST")?6:-1;
    if(!equal(method,"GET")&&!equal(method,"HEAD"))return -1;
    if(equal(path,"/"))return 1;
    if(equal(path,"/healthz"))return 2;
    if(equal(path,"/api/capabilities"))return 3;
    if(equal(path,"/events"))return 4;
    if(equal(path,"/ws/status"))return equal(method,"GET")?5:-1;
    return 0;
}
