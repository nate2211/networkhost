// Explicit middleware for a service you own. No headers, paths, bodies or credentials.
// Example: server.on('request', observeHttp); install before your request handler.
const {performance} = require('node:perf_hooks');
const methods = new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']);
function makeObserver(write) {
  if (typeof write !== 'function') throw new TypeError('metadata writer required');
  return function observeHttp(req,res) {
    const start=performance.now();
    const method=methods.has(req.method)?req.method:'OTHER';
    res.once('finish',()=> {
      const row={phase:'response_finished',method,status:res.statusCode,duration_ms:Math.round((performance.now()-start)*1000)/1000,pid:process.pid};
      try { write(JSON.stringify(row)+'\n'); } catch { /* optional diagnostics never abort service */ }
    });
  };
}
module.exports={makeObserver};
