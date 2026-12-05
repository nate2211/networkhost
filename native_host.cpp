// NativeGateway V4: independent, bounded application service. No forwarding.
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/json.hpp>
#include <boost/json/src.hpp>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include <unordered_map>
#include <sstream>
namespace net=boost::asio; namespace beast=boost::beast; namespace http=beast::http;
namespace ws=beast::websocket; namespace json=boost::json;
using tcp=net::ip::tcp; using ec=boost::system::error_code; using namespace std::chrono_literals;
struct Config { std::string bind="127.0.0.1"; unsigned port=0, workers=4, sessions=128, queue=4096, buffer=65536; };
class TelemetryQueue {
 std::mutex mutex_; std::condition_variable cv_; std::deque<std::string> q_; bool stopping_=false; unsigned cap_; std::thread writer_;
 public: std::atomic<uint64_t> dropped{0};
 explicit TelemetryQueue(unsigned cap):cap_(cap),writer_([this]{for(;;){std::string s; {std::unique_lock<std::mutex> l(mutex_);cv_.wait(l,[&]{return stopping_||!q_.empty();});if(q_.empty()&&stopping_)return;s=std::move(q_.front());q_.pop_front();}std::cout<<s<<'\n'<<std::flush;}}){}
 void push(json::object o){auto s=json::serialize(o);std::lock_guard<std::mutex> l(mutex_);if(q_.size()>=cap_){++dropped;return;}q_.push_back(std::move(s));cv_.notify_one();}
 ~TelemetryQueue(){{std::lock_guard<std::mutex> l(mutex_);stopping_=true;}cv_.notify_one();writer_.join();}
};
struct ConnectionManager {
 std::atomic<uint64_t> next{0},active{0},accepted{0},rejected{0},requests{0},bytes_in{0},bytes_out{0};
 bool reserve(unsigned max){auto n=active.load();while(n<max){if(active.compare_exchange_weak(n,n+1))return true;}++rejected;return false;}
};
struct Shared {Config cfg; TelemetryQueue telemetry; ConnectionManager connections;
 explicit Shared(Config c):cfg(c),telemetry(c.queue){}
 void event(uint64_t id,const char* stage,const char* protocol,const char* route="",unsigned status=0,size_t bytes=0,double ms=0){telemetry.push({{"type","event"},{"session",id},{"stage",stage},{"protocol",protocol},{"route",route},{"status",status},{"bytes",bytes},{"duration_ms",ms}});}
 json::object metrics(){auto& c=connections;return {{"type","metrics"},{"active",c.active.load()},{"accepted",c.accepted.load()},{"rejected",c.rejected.load()},{"requests",c.requests.load()},{"bytes_in",c.bytes_in.load()},{"bytes_out",c.bytes_out.load()},{"telemetry_dropped",telemetry.dropped.load()}};}
};
class Session: public std::enable_shared_from_this<Session> {
 beast::tcp_stream stream_; beast::flat_buffer buffer_; std::shared_ptr<Shared> state_; uint64_t id_; unsigned count_=0; bool closed_=false; const char* proto_="HTTP/1.1";
 std::unique_ptr<http::request_parser<http::string_body>> parser_; std::unique_ptr<ws::stream<beast::tcp_stream>> websocket_;
 net::steady_timer timer_; std::chrono::steady_clock::time_point begin_; std::string wire_; std::string ws_reply_="{\"service\":\"NativeGateway\",\"ok\":true}"; unsigned sse_count_=0;
 public: Session(tcp::socket s,std::shared_ptr<Shared> st):stream_(std::move(s)),buffer_(st->cfg.buffer),state_(std::move(st)),id_(++state_->connections.next),timer_(stream_.get_executor()){}
 ~Session(){if(!closed_) {--state_->connections.active;}}
 void start(){state_->event(id_,"accepted",proto_);state_->event(id_,"established",proto_);read();}
 private:
 void finish(const char* reason){if(closed_)return;closed_=true;--state_->connections.active;ec e;timer_.cancel();if(websocket_)beast::get_lowest_layer(*websocket_).socket().close(e);else stream_.socket().close(e);state_->event(id_,reason,proto_);}
 void read(){if(count_>=100){finish("request_limit");return;}parser_=std::make_unique<http::request_parser<http::string_body>>();parser_->header_limit(8192);parser_->body_limit(state_->cfg.buffer/2);stream_.expires_after(15s);begin_=std::chrono::steady_clock::now();http::async_read(stream_,buffer_,*parser_,[self=shared_from_this()](ec e,size_t n){if(e){self->finish(e==http::error::end_of_stream?"closed":"read_error");return;}self->state_->connections.bytes_in+=n;self->handle(self->parser_->release(),n);});}
 void handle(http::request<http::string_body> req,size_t n){++count_;++state_->connections.requests;auto path=req.target(); const char* route="unknown";unsigned status=200;std::string body,ctype="application/json";bool get=req.method()==http::verb::get,head=req.method()==http::verb::head;
 if(path=="/ws/status"&&get&&ws::is_upgrade(req)&&buffer_.size()==0){proto_="WebSocket";state_->event(id_,"request",proto_,"ws_status",0,n);upgrade(std::move(req));return;}
 if(path=="/events"&&get&&req.version()==11&&buffer_.size()==0){proto_="SSE";state_->event(id_,"request",proto_,"events",0,n);sse_start();return;}
 if(path=="/rpc"&&req.method()==http::verb::post){route="rpc";proto_="JSON-RPC";body=rpc(req.body(),status);}
 else if(!get&&!head){status=405;body="{\"error\":\"Method not allowed\"}";}
 else if(path=="/healthz"||path=="/readyz"||path=="/api/status"||path=="/"){route="health";body="{\"ok\":true,\"service\":\"NativeGatewayHost\"}";}
 else if(path=="/api/capabilities"){route="capabilities";body="{\"protocols\":[\"HTTP/1.1\",\"WebSocket\",\"SSE\",\"JSON-RPC\"],\"raw_capture\":false}";}
 else {status=404;body="{\"error\":\"Not found\"}";}
 state_->event(id_,"request",proto_,route,0,n);
 auto res=std::make_shared<http::response<http::string_body>>(static_cast<http::status>(status),req.version());res->set(http::field::server,"NativeGatewayHost");res->set(http::field::content_type,ctype);res->set(http::field::cache_control,"no-store");res->set("X-Content-Type-Options","nosniff");res->keep_alive(req.keep_alive()&&count_<100);if(!head&&status!=204)res->body()=body; if(status!=204)res->content_length(body.size());
 stream_.expires_after(10s);http::async_write(stream_,*res,[self=shared_from_this(),res,route,status](ec e,size_t bytes){if(e){self->finish("write_error");return;}self->state_->connections.bytes_out+=bytes;self->state_->event(self->id_,"response",self->proto_,route,status,bytes,self->elapsed());self->proto_="HTTP/1.1";if(res->keep_alive())self->read();else self->finish("closed");});}
 double elapsed(){return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-begin_).count();}
 std::string rpc(std::string const& raw,unsigned& status){json::object out={{"jsonrpc","2.0"},{"id",nullptr}};ec e;auto v=json::parse(raw,e);int code=0;const char* msg="";bool notification=false;
 if(e){code=-32700;msg="Parse error";}else if(!v.is_object()){code=-32600;msg="Invalid request";}else{auto& o=v.as_object();auto ver=o.if_contains("jsonrpc"),method=o.if_contains("method"),id=o.if_contains("id"),params=o.if_contains("params");
 if(!ver||!ver->is_string()||ver->as_string()!="2.0"||!method||!method->is_string()||(id&&!(id->is_null()||id->is_int64()||(id->is_string()&&id->as_string().size()<=64)))){code=-32600;msg="Invalid request";}
 else{if(id)out["id"]=*id;else notification=true;if(params&&!(params->is_null()||(params->is_object()&&params->as_object().empty())||(params->is_array()&&params->as_array().empty()))){code=-32602;msg="Invalid params";}else if(method->as_string()=="gateway.health")out["result"]={{"ok",true},{"service","NativeGatewayHost"}};else if(method->as_string()=="gateway.capabilities")out["result"]={{"protocols",json::array{"HTTP/1.1","WebSocket","SSE","JSON-RPC"}}};else{code=-32601;msg="Method not found";}}}
 if(notification){status=204;return "";}if(code)out["error"]={{"code",code},{"message",msg}};return json::serialize(out);}
 void upgrade(http::request<http::string_body> req){stream_.expires_never();websocket_=std::make_unique<ws::stream<beast::tcp_stream>>(std::move(stream_));websocket_->set_option(ws::stream_base::timeout{10s,30s,true});websocket_->read_message_max(1024);auto request=std::make_shared<http::request<http::string_body>>(std::move(req));websocket_->async_accept(*request,[self=shared_from_this(),request](ec e){if(e){self->finish("upgrade_error");return;}self->state_->event(self->id_,"response",self->proto_,"ws_status",101,0,self->elapsed());self->ws_send();});}
 void ws_send(){websocket_->text(true);websocket_->async_write(net::buffer(ws_reply_),[self=shared_from_this()](ec e,size_t n){if(e){self->finish("write_error");return;}self->state_->connections.bytes_out+=n;self->state_->event(self->id_,"message_out",self->proto_,"ws_status",0,n);self->ws_read();});}
 void ws_read(){if(count_>=100){websocket_->async_close(ws::close_code::normal,[self=shared_from_this()](ec){self->finish("message_limit");});return;}websocket_->async_read(buffer_,[self=shared_from_this()](ec e,size_t n){if(e){self->finish(e==ws::error::closed?"closed":"read_error");return;}++self->count_;self->state_->connections.bytes_in+=n;bool ok=self->websocket_->got_text()&&beast::buffers_to_string(self->buffer_.data())=="status";self->buffer_.consume(self->buffer_.size());self->state_->event(self->id_,"message_in",self->proto_,"ws_status",0,n);if(!ok){self->websocket_->async_close(ws::close_code::policy_error,[self](ec){self->finish("unsupported_message");});return;}self->ws_send();});}
 void sse_start(){wire_="HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";stream_.expires_after(10s);net::async_write(stream_,net::buffer(wire_),[self=shared_from_this()](ec e,size_t n){if(e){self->finish("write_error");return;}self->state_->connections.bytes_out+=n;self->state_->event(self->id_,"response",self->proto_,"events",200,n,self->elapsed());self->sse_tick();});}
 void sse_tick(){bool last=sse_count_>=60;std::string data="event: status\ndata: {\"ok\":true,\"sequence\":"+std::to_string(++sse_count_)+"}\n\n";std::ostringstream s;s<<std::hex<<data.size()<<"\r\n"<<data<<"\r\n";wire_=last?"0\r\n\r\n":s.str();stream_.expires_after(10s);net::async_write(stream_,net::buffer(wire_),[self=shared_from_this(),last](ec e,size_t n){if(e||last){self->finish(e?"write_error":"stream_limit");return;}self->state_->connections.bytes_out+=n;self->state_->event(self->id_,"message_out",self->proto_,"events",0,n);self->timer_.expires_after(1s);self->timer_.async_wait([self](ec e){if(!e)self->sse_tick();});});}
};
class NativeGatewayRuntime {
 Config cfg_;net::io_context io_;tcp::acceptor listener_;net::steady_timer heartbeat_;net::signal_set signals_;std::shared_ptr<Shared> state_;std::vector<std::thread> workers_; bool stopped_=false;
 public:explicit NativeGatewayRuntime(Config c):cfg_(c),io_(c.workers),listener_(net::make_strand(io_)),heartbeat_(listener_.get_executor()),signals_(listener_.get_executor(),SIGINT,SIGTERM),state_(std::make_shared<Shared>(c)){}
 void initialize(){auto address=net::ip::make_address(cfg_.bind);tcp::endpoint ep(address,cfg_.port);listener_.open(ep.protocol());if(address.is_v6())listener_.set_option(net::ip::v6_only(true));
 #ifdef _WIN32
 BOOL exclusive=TRUE;if(::setsockopt(listener_.native_handle(),SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive))!=0)throw std::runtime_error("exclusive bind failed");
 #endif
 listener_.bind(ep);listener_.listen(64);state_->telemetry.push({{"type","ready"},{"port",listener_.local_endpoint().port()},{"bind",cfg_.bind},{"workers",cfg_.workers},{"max_sessions",cfg_.sessions}});}
 void start(){accept();tick();signals_.async_wait([this](ec e,int){if(!e)stop();});for(unsigned i=1;i<cfg_.workers;++i)workers_.emplace_back([this]{io_.run();});io_.run();for(auto& t:workers_)t.join();}
 void stop(){if(stopped_)return;stopped_=true;ec e;listener_.close(e);heartbeat_.cancel();signals_.cancel(e);io_.stop();}
 private:void accept(){listener_.async_accept(net::make_strand(io_),[this](ec e,tcp::socket socket){if(!e){++state_->connections.accepted;if(state_->connections.reserve(cfg_.sessions))std::make_shared<Session>(std::move(socket),state_)->start();else{ec ignored;socket.close(ignored);}}if(listener_.is_open())accept();});}
 void tick(){heartbeat_.expires_after(1s);heartbeat_.async_wait([this](ec e){if(!e){state_->telemetry.push(state_->metrics());tick();}});}
};
int main(int argc,char**argv){try{Config c;for(int i=1;i<argc;i+=2){if(i+1>=argc)throw std::runtime_error("missing argument");std::string k=argv[i],v=argv[i+1];if(k=="--bind"){c.bind=v;continue;}size_t end=0;auto n=std::stoul(v,&end);if(end!=v.size()||n>65536)throw std::runtime_error("invalid numeric option");if(k=="--port")c.port=n;else if(k=="--workers")c.workers=n;else if(k=="--sessions")c.sessions=n;else if(k=="--queue")c.queue=n;else if(k=="--buffer")c.buffer=n;else throw std::runtime_error("unknown option");}if(c.port>65535||c.workers<1||c.workers>16||c.sessions<1||c.sessions>512||c.queue<16||c.queue>16384||c.buffer<16384||c.buffer>65536)throw std::runtime_error("configuration outside resource limits");NativeGatewayRuntime runtime(c);runtime.initialize();runtime.start();return 0;}catch(std::exception const& e){std::cerr<<"NativeGatewayHost: "<<e.what()<<'\n';return 1;}}
