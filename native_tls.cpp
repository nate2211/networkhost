// Native TLS/ALPN application server. Fixed worker pool; bounded local status services.
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast.hpp>
#include <boost/json.hpp>
#include <condition_variable>
#include <deque>
#include <algorithm>
#include <vector>
#ifndef NGHTTP2_NO_SSIZE_T
#define NGHTTP2_NO_SSIZE_T
#endif
#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>
#include <atomic>
#include <iostream>
#include <mutex>
#include <map>
#include <thread>
#include <array>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
namespace net=boost::asio; namespace ssl=net::ssl; namespace beast=boost::beast; namespace http=beast::http;
namespace json=boost::json;
using tcp=net::ip::tcp; using ec=boost::system::error_code; using namespace std::chrono_literals;
// stdout is consumed by Python; an overloaded UI must not block TLS workers.
class TLSJournal {
 std::mutex lock_;std::condition_variable cv_;std::deque<std::string> queue_;bool stopping_=false;std::thread writer_;
 public:std::atomic<unsigned long long> dropped{0};
 TLSJournal():writer_([this]{for(;;){std::string row;{std::unique_lock<std::mutex> l(lock_);cv_.wait(l,[&]{return stopping_||!queue_.empty();});if(queue_.empty()&&stopping_)return;row=std::move(queue_.front());queue_.pop_front();}std::cout<<row<<'\n'<<std::flush;}}){}
 ~TLSJournal(){{std::lock_guard<std::mutex> l(lock_);stopping_=true;}cv_.notify_one();writer_.join();}
 void push(std::string row){std::lock_guard<std::mutex> l(lock_);if(queue_.size()>=4096){++dropped;return;}queue_.push_back(std::move(row));cv_.notify_one();}
};
struct State { std::atomic<unsigned> active{0},accepted{0},rejected{0},requests{0},next{0}; std::atomic<unsigned long long> bytes_in{0},bytes_out{0}; TLSJournal journal; unsigned max=128; std::map<std::string,std::string> routes;
 void emit(std::string s){journal.push(std::move(s));}
 void event(unsigned id,std::string stage,std::string proto,unsigned status=0,size_t bytes=0,const std::string& method="",const std::string& route="",int error_code=0){emit(json::serialize(json::object{{"type","event"},{"session",id},{"stage",stage},{"protocol",proto},{"status",status},{"bytes",bytes},{"method",method},{"route",route},{"error_code",error_code}}));}
 void metrics(){emit(json::serialize(json::object{{"type","metrics"},{"active",active.load()},{"accepted",accepted.load()},{"rejected",rejected.load()},{"requests",requests.load()},{"bytes_in",bytes_in.load()},{"bytes_out",bytes_out.load()},{"telemetry_dropped",journal.dropped.load()}}));}
 std::string safe_method(const std::string& m){return m=="GET"||m=="HEAD"||m=="POST"||m=="OPTIONS"?m:"OTHER";}
 std::string safe_route(const std::string& p){if(p=="/"||p=="/healthz"||p=="/readyz"||p=="/api/status"||p=="/api/capabilities"||p=="/rpc"||p=="/api/protocols")return p;return routes.count(p)?"/services/{registered}":"[other path]";}
 std::string capabilities(){return R"({"service":"NativeGatewayTLS","protocols":["HTTPS/1.1","HTTP/2","JSON-RPC"],"routes":["/","/healthz","/readyz","/api/status","/api/protocols","/api/capabilities","/rpc"]})";}
 std::pair<unsigned,std::string> rpc(const std::string& raw){
  if(raw.size()>2048)return {413,R"({"error":"request too large"})"};
  json::object result{{"jsonrpc","2.0"},{"id",nullptr}};ec err;auto parsed=json::parse(raw,err);int code=0;const char* msg="";bool notification=false;
  if(err){code=-32700;msg="Parse error";}else if(!parsed.is_object()){code=-32600;msg="Invalid Request";}
  else{auto& o=parsed.as_object();auto version=o.if_contains("jsonrpc"),method=o.if_contains("method"),id=o.if_contains("id"),params=o.if_contains("params");
   if(!version||!version->is_string()||version->as_string()!="2.0"||!method||!method->is_string()||(id&&!(id->is_null()||id->is_int64()||(id->is_string()&&id->as_string().size()<=64)))){code=-32600;msg="Invalid Request";}
   else{if(id)result["id"]=*id;else notification=true;
    if(params&&!(params->is_null()||(params->is_array()&&params->as_array().empty())||(params->is_object()&&params->as_object().empty()))){code=-32602;msg="Invalid params";}
    else if(method->as_string()=="gateway.health")result["result"]={{"ok",true},{"service","NativeGatewayTLS"}};
    else if(method->as_string()=="gateway.capabilities")result["result"]=json::parse(capabilities());
    else{code=-32601;msg="Method not found";}
   }
  }
  if(notification)return {204,""};if(code)result["error"]={{"code",code},{"message",msg}};return {200,json::serialize(result)};
 }
 std::pair<unsigned,std::string> response(const std::string& method,const std::string& path,const std::string& body="",const std::string& content_type=""){
  ++requests;if(path=="/rpc"){if(method!="POST")return {405,R"({"error":"method not allowed"})"};if(content_type!="application/json"&&content_type.rfind("application/json;",0)!=0)return {415,R"({"error":"JSON required"})"};return rpc(body);}
  if(method!="GET"&&method!="HEAD")return {405,R"({"error":"method not allowed"})"};
  if(path=="/api/capabilities"||path=="/api/protocols")return {200,capabilities()};
  if(path=="/"||path=="/healthz"||path=="/readyz"||path=="/api/status")return {200,R"({"ok":true,"service":"NativeGatewayTLS"})"};
  auto it=routes.find(path);if(it!=routes.end())return {200,it->second};return {404,R"({"error":"not found"})"};
 }
};
static int alpn(SSL*,const unsigned char** out,unsigned char* outlen,const unsigned char* in,unsigned int n,void*){static const unsigned char supported[]={2,'h','2',8,'h','t','t','p','/','1','.','1'};unsigned char* selected=nullptr;if(SSL_select_next_proto(&selected,outlen,supported,sizeof(supported),in,n)==OPENSSL_NPN_NEGOTIATED){*out=selected;return SSL_TLSEXT_ERR_OK;}return SSL_TLSEXT_ERR_NOACK;}
struct H2Stream {std::string method,path,body,request_body,content_type; size_t headers=0,received=0,offset=0; bool responded=false;};
class Session:public std::enable_shared_from_this<Session>{
 ssl::stream<beast::tcp_stream> stream; beast::flat_buffer buffer{65536}; std::unique_ptr<http::request_parser<http::string_body>> parser; std::shared_ptr<State> state; unsigned id; bool closed=false; std::string proto="TLS"; nghttp2_session* h2=nullptr; std::map<int32_t,H2Stream> streams; std::array<uint8_t,16384> input{}; std::vector<uint8_t> output; unsigned count=0;
 public:Session(tcp::socket s,ssl::context& ctx,std::shared_ptr<State> st):stream(std::move(s),ctx),state(st),id(++st->next){} ~Session(){if(h2)nghttp2_session_del(h2);if(!closed)--state->active;}
 void start(){state->event(id,"accepted",proto);beast::get_lowest_layer(stream).expires_after(10s);stream.async_handshake(ssl::stream_base::server,[self=shared_from_this()](ec e){if(e){self->state->event(self->id,"handshake_diagnostic","TLS",0,0,"","",e.value());return self->finish("handshake_error");}const unsigned char* p=nullptr;unsigned n=0;SSL_get0_alpn_selected(self->stream.native_handle(),&p,&n);self->proto=n==2&&p[0]=='h'&&p[1]=='2'?"HTTP/2":"HTTPS/1.1";self->state->event(self->id,"established",self->proto);if(self->proto=="HTTP/2")self->start_h2();else self->read_http();});}
 private:void finish(std::string why){if(closed)return;closed=true;--state->active;ec e;beast::get_lowest_layer(stream).socket().close(e);state->event(id,why,proto);}
 void read_http(){if(++count>100)return finish("request_limit");parser=std::make_unique<http::request_parser<http::string_body>>();parser->header_limit(8192);parser->body_limit(32768);beast::get_lowest_layer(stream).expires_after(20s);http::async_read(stream,buffer,*parser,[self=shared_from_this()](ec e,size_t n){if(e)return self->finish("closed");auto req=self->parser->release();self->state->bytes_in+=n;auto r=self->state->response(std::string(req.method_string()),std::string(req.target()),req.body(),std::string(req[http::field::content_type]));auto method=self->state->safe_method(std::string(req.method_string())),route=self->state->safe_route(std::string(req.target()));self->state->event(self->id,"request",self->proto,0,n,method,route);auto res=std::make_shared<http::response<http::string_body>>(static_cast<http::status>(r.first),req.version());res->set(http::field::content_type,"application/json");res->set(http::field::cache_control,"no-store");res->keep_alive(req.keep_alive());if(req.method()!=http::verb::head)res->body()=r.second;if(r.first!=204)res->content_length(r.second.size());beast::get_lowest_layer(self->stream).expires_after(10s);http::async_write(self->stream,*res,[self,res,status=r.first,method,route](ec err,size_t bytes){if(err)return self->finish("write_error");self->state->bytes_out+=bytes;self->state->event(self->id,"response",self->proto,status,bytes,method,route);if(res->keep_alive())self->read_http();else self->finish("closed");});});}
 static int begin_headers(nghttp2_session*,const nghttp2_frame* f,void* u){auto& s=*static_cast<Session*>(u);if(f->hd.type==NGHTTP2_HEADERS&&f->headers.cat==NGHTTP2_HCAT_REQUEST){if(s.streams.size()>=32||++s.count>100)return NGHTTP2_ERR_CALLBACK_FAILURE;s.streams.emplace(f->hd.stream_id,H2Stream{});}return 0;}
 static int header(nghttp2_session*,const nghttp2_frame* f,const uint8_t* name,size_t nl,const uint8_t* val,size_t vl,uint8_t,void* u){auto& s=*static_cast<Session*>(u);auto it=s.streams.find(f->hd.stream_id);if(it==s.streams.end())return 0;auto& x=it->second;if(nl+vl>8192||x.headers+nl+vl>8192)return NGHTTP2_ERR_CALLBACK_FAILURE;x.headers+=nl+vl;std::string k(reinterpret_cast<const char*>(name),nl);if(k==":method")x.method.assign(reinterpret_cast<const char*>(val),vl);if(k==":path")x.path.assign(reinterpret_cast<const char*>(val),vl);if(k=="content-type")x.content_type.assign(reinterpret_cast<const char*>(val),vl);return 0;}
 static int data(nghttp2_session*,uint8_t,int32_t sid,const uint8_t* raw,size_t len,void* u){auto& s=*static_cast<Session*>(u);auto i=s.streams.find(sid);if(i!=s.streams.end()){auto& x=i->second;x.received+=len;if(x.received>32768)return NGHTTP2_ERR_CALLBACK_FAILURE;if(x.path=="/rpc"&&x.request_body.size()<=2048){size_t keep=std::min(len,2049-x.request_body.size());x.request_body.append(reinterpret_cast<const char*>(raw),keep);}}return 0;}
 static nghttp2_ssize body_read(nghttp2_session*,int32_t,uint8_t* buf,size_t len,uint32_t* flags,nghttp2_data_source* src,void*){auto& x=*static_cast<H2Stream*>(src->ptr);size_t n=std::min(len,x.body.size()-x.offset);std::copy_n(x.body.data()+x.offset,n,buf);x.offset+=n;if(x.offset==x.body.size())*flags|=NGHTTP2_DATA_FLAG_EOF;return static_cast<nghttp2_ssize>(n);}
 static nghttp2_nv nv(const char* k,const std::string& v){return {reinterpret_cast<uint8_t*>(const_cast<char*>(k)),reinterpret_cast<uint8_t*>(const_cast<char*>(v.data())),strlen(k),v.size(),NGHTTP2_NV_FLAG_NONE};}
 static int frame(nghttp2_session* h,const nghttp2_frame* f,void* u){auto& s=*static_cast<Session*>(u);if((f->hd.type!=NGHTTP2_HEADERS&&f->hd.type!=NGHTTP2_DATA)||!(f->hd.flags&NGHTTP2_FLAG_END_STREAM))return 0;auto it=s.streams.find(f->hd.stream_id);if(it==s.streams.end()||it->second.responded)return 0;auto& x=it->second;x.responded=true;auto r=s.state->response(x.method,x.path,x.request_body,x.content_type);x.body=std::move(r.second);std::string status=std::to_string(r.first),ct="application/json",cl=std::to_string(x.body.size());nghttp2_nv headers[]={nv(":status",status),nv("content-type",ct),nv("content-length",cl)};nghttp2_data_provider2 dp{};dp.source.ptr=&x;dp.read_callback=body_read;s.state->event(s.id,"request",s.proto,0,x.received,s.state->safe_method(x.method),s.state->safe_route(x.path));int rc=nghttp2_submit_response2(h,f->hd.stream_id,headers,r.first==204?2:3,(x.method=="HEAD"||r.first==204)?nullptr:&dp);if(rc!=0)return NGHTTP2_ERR_CALLBACK_FAILURE;s.state->event(s.id,"response",s.proto,r.first,x.method=="HEAD"?0:x.body.size(),s.state->safe_method(x.method),s.state->safe_route(x.path));return 0;}
 static int close_stream(nghttp2_session*,int32_t sid,uint32_t,void* u){static_cast<Session*>(u)->streams.erase(sid);return 0;}
 void start_h2(){nghttp2_session_callbacks* cb=nullptr;if(nghttp2_session_callbacks_new(&cb))return finish("h2_error");nghttp2_session_callbacks_set_on_begin_headers_callback(cb,begin_headers);nghttp2_session_callbacks_set_on_header_callback(cb,header);nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb,data);nghttp2_session_callbacks_set_on_frame_recv_callback(cb,frame);nghttp2_session_callbacks_set_on_stream_close_callback(cb,close_stream);int rc=nghttp2_session_server_new(&h2,cb,this);nghttp2_session_callbacks_del(cb);if(rc)return finish("h2_error");nghttp2_settings_entry settings[]={{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,32},{NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,8192},{NGHTTP2_SETTINGS_HEADER_TABLE_SIZE,4096}};if(nghttp2_submit_settings(h2,NGHTTP2_FLAG_NONE,settings,3))return finish("h2_error");flush_h2();}
 void flush_h2(){output.clear();const uint8_t* p=nullptr;for(;;){auto n=nghttp2_session_mem_send2(h2,&p);if(n<0)return finish("h2_error");if(!n)break;if(output.size()+static_cast<size_t>(n)>262144)return finish("output_limit");output.insert(output.end(),p,p+n);}if(output.empty())return read_h2();beast::get_lowest_layer(stream).expires_after(10s);net::async_write(stream,net::buffer(output),[self=shared_from_this()](ec e,size_t n){if(e)return self->finish("write_error");self->state->bytes_out+=n;self->read_h2();});}
 void read_h2(){if(!nghttp2_session_want_read(h2)&&!nghttp2_session_want_write(h2))return finish("closed");beast::get_lowest_layer(stream).expires_after(30s);stream.async_read_some(net::buffer(input),[self=shared_from_this()](ec e,size_t n){if(e)return self->finish("closed");self->state->bytes_in+=n;auto used=nghttp2_session_mem_recv2(self->h2,self->input.data(),n);if(used<0||static_cast<size_t>(used)!=n)return self->finish("h2_error");self->flush_h2();});}
};
int main(int argc,char**argv){try{std::map<std::string,std::string> a;for(int i=1;i<argc;i+=2){if(i+1>=argc)throw std::runtime_error("missing argument");a[argv[i]]=argv[i+1];}auto get=[&](std::string k,std::string d){return a.count(k)?a[k]:d;};auto bind=get("--bind","127.0.0.1");unsigned port=std::stoul(get("--port","0")),workers=std::stoul(get("--workers","4")),limit=std::stoul(get("--sessions","128"));if(port>65535||workers<1||workers>16||limit<1||limit>512)throw std::runtime_error("invalid limits");auto st=std::make_shared<State>();st->max=limit;if(a.count("--routes")){std::ifstream f(a.at("--routes"));if(!f)throw std::runtime_error("route registry unavailable");std::string line;while(std::getline(f,line)){auto t=line.find('\t');if(t==std::string::npos||line.size()>4096||st->routes.size()>=32)throw std::runtime_error("invalid route registry");auto path=line.substr(0,t);if(path.rfind("/services/",0)!=0||path.size()>128||st->routes.count(path))throw std::runtime_error("invalid route path");st->routes.emplace(path,line.substr(t+1));}}ssl::context ctx(ssl::context::tls_server);SSL_CTX_set_min_proto_version(ctx.native_handle(),TLS1_2_VERSION);SSL_CTX_set_alpn_select_cb(ctx.native_handle(),alpn,nullptr);ctx.use_certificate_chain_file(a.at("--cert"));ctx.use_private_key_file(a.at("--key"),ssl::context::pem);if(SSL_CTX_check_private_key(ctx.native_handle())!=1)throw std::runtime_error("key mismatch");net::io_context io;auto strand=net::make_strand(io);tcp::acceptor listener(strand);auto addr=net::ip::make_address(bind);tcp::endpoint ep(addr,port);listener.open(ep.protocol());if(addr.is_v6())listener.set_option(net::ip::v6_only(true));
#ifdef _WIN32
 BOOL exclusive=TRUE;if(::setsockopt(listener.native_handle(),SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive))!=0)throw std::runtime_error("exclusive bind failed");
#endif
 listener.bind(ep);listener.listen(64);net::steady_timer timer(strand);net::signal_set signals(strand,SIGINT,SIGTERM);std::function<void()> accept,tick;accept=[&]{listener.async_accept(net::make_strand(io),[&](ec e,tcp::socket s){if(!e){++st->accepted;if(st->active>=st->max){++st->rejected;ec ignored;s.close(ignored);}else{++st->active;std::make_shared<Session>(std::move(s),ctx,st)->start();}}if(listener.is_open())accept();});};tick=[&]{timer.expires_after(1s);timer.async_wait([&](ec e){if(!e){st->metrics();tick();}});};signals.async_wait([&](ec e,int){if(!e){ec ignored;listener.close(ignored);timer.cancel();io.stop();}});st->emit("{\"type\":\"ready\",\"bind\":\""+bind+"\",\"port\":"+std::to_string(listener.local_endpoint().port())+",\"protocol\":\"TLS/ALPN\"}");accept();tick();std::vector<std::thread> threads;for(unsigned i=1;i<workers;++i)threads.emplace_back([&]{io.run();});io.run();for(auto& t:threads)t.join();return 0;}catch(std::exception const& e){std::cerr<<e.what()<<std::endl;return 1;}}
