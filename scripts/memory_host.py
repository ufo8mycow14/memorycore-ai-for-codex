"""Standard synthetic memory host: automatic local semantic enhancement, bounded work."""
import argparse
import concurrent.futures
import copy
import hashlib
import json
import math
import queue
import sys
import threading
import uuid
import os
import subprocess
import tempfile
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from scripts.vector_pipeline import BrokerClient, RERANKER_NAME, FAST_RERANKER_NAME, DEFAULT_RERANKER_NAME
from scripts.resource_budget import ResourceBudget, sqlite_cache_budget
from scripts.model_pool import ModelPool
from scripts.index_telemetry import IndexLatency, IndexStages
from scripts.shared_models import SharedModels
from scripts.verification_jobs import VerificationJobs
from scripts.resource_limits import InferenceLimits
from scripts.memory_policy import check_text, read_bounded
from scripts.knowledge_layer import MAX_SOURCE, SourceRoot, relative_path, canonical
from scripts.code_context import context_packet


def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key]=value
    return result


class ScopePolling:
    """Back off idle scopes without losing a mutation that races with a poll."""
    def __init__(self,clock=time.monotonic):
        self.clock=clock
        self.lock=threading.Lock()
        self.scopes={}

    def due(self,scope):
        with self.lock:
            next_poll,generation=self.scopes.get(scope,(0,0))
            return generation if self.clock()>=next_poll else None

    def defer(self,scope,generation,seconds=.5):
        with self.lock:
            if self.scopes.get(scope,(0,0))[1]==generation:
                self.scopes[scope]=(self.clock()+seconds,generation)

    def wake(self,scope):
        with self.lock:
            self.scopes[scope]=(0,self.scopes.get(scope,(0,0))[1]+1)


def vector_write_batches(items):
    batch=[]
    size=2
    for item in items:
        cost=len(json.dumps(item,separators=(",",":"),allow_nan=False).encode())+1
        if cost>60000:
            raise ValueError("Vector item exceeds maintenance frame budget")
        if batch and (len(batch)>=8 or size+cost>60000):
            yield batch
            batch=[]
            size=2
        batch.append(item)
        size+=cost
    if batch:
        yield batch


_READ_ADMIN_ACTIONS = {
    "export",
    "verify",
    "inspect",
    "list",
    "stats",
    "recall-exact",
    "recall",
    "knowledge-page",
    "vector-jobs",
    "vector-status",
    "vector-recall",
    "archive-retention-status",
}
_READ_CALL_ACTIONS = {
    "recall",
    "review",
    "freshness",
    "relations",
    "graph",
    "review_forget",
    "code_context",
}
_READ_ROUTING_OPERATIONS = {
    "routing-plan",
    "routing-recall",
    "routing-export",
    "routing-calibrate",
}


def interactive_request_is_write(request):
    """Return whether a host request can mutate the durable broker state.

    The Rust broker assigns read/write lanes from the same operation/action
    contract.  The host uses this predicate only to pause background index
    writes, so unknown or malformed requests fail conservatively as writes.
    """
    if not isinstance(request, dict):
        return False
    operation = request.get("operation")
    if operation in {"ping", "catalogue", *_READ_ROUTING_OPERATIONS}:
        return False
    if operation == "admin":
        outer = request.get("arguments")
        if not isinstance(outer, dict):
            return True
        action = outer.get("action")
        if action in _READ_ADMIN_ACTIONS:
            return False
        if action == "prune":
            arguments = outer.get("arguments")
            if not isinstance(arguments, dict):
                return True
            return arguments.get("apply") is True
        return True
    if operation == "call":
        outer = request.get("arguments")
        if not isinstance(outer, dict):
            return True
        name = outer.get("name")
        arguments = outer.get("arguments")
        if name == "memory":
            if not isinstance(arguments, dict):
                return True
            actions = [key for key in {
                "recall",
                "propose",
                "review",
                "accept",
                "reject",
                "freshness",
                "relations",
                "graph",
                "review_forget",
                "forget",
                "code_context",
            } if key in arguments]
            return len(actions) != 1 or actions[0] not in _READ_CALL_ACTIONS
        if isinstance(name, str):
            return name.removeprefix("memory_") not in _READ_CALL_ACTIONS
        return True
    # background-propose, routing mutations and future operations are writes
    # unless explicitly listed above as read-only.
    return True


def foreground_pool_sizes(inference_limit):
    """Return bounded read/write executor sizes for foreground requests.

    Reads get the existing inference-scaled capacity.  Writes share one
    SQLite writer and therefore need only a smaller feeder lane; limiting that
    lane keeps durable writer waiters from consuming all read capacity.
    """
    if not isinstance(inference_limit,int) or inference_limit < 1:
        raise ValueError("Invalid foreground inference limit")
    return min(24,max(8,inference_limit*4)), min(8,max(2,inference_limit))


class ModelProcess:
    """A stalled native inference can be killed without stopping the database host."""
    def __init__(self,cache,environment,threads=2,containment=None,rerank=False,parallel_slots=2,reranker_name=DEFAULT_RERANKER_NAME,embedding_profile="bge-int8"):
        if not 1<=parallel_slots<=8:
            raise ValueError("Model concurrency bound")
        if embedding_profile not in {"bge-int8","bge-legacy"}:
            raise ValueError("Unreviewed embedding profile")
        self.parallel_slots=parallel_slots
        command=[sys.executable,"-B","-m","scripts.vector_pipeline","embedding-server","--cache",str(cache),"--threads",str(threads),"--supervised","--parallel-slots",str(parallel_slots)]
        if rerank:
            command.extend(["--rerank","--reranker-name",reranker_name])
        command.extend(["--embedding-profile",embedding_profile])
        self.process=subprocess.Popen(command,
            cwd=Path(__file__).resolve().parents[1],env=environment,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
        self.responses=queue.Queue(maxsize=1)
        self.pending={}
        self.pending_lock=threading.Lock()
        self.write_lock=threading.Lock()
        self.close_lock=threading.Lock()
        self.failed=threading.Event()
        def read():
            try:
                while True:
                    raw=self.process.stdout.readline(1024*1024+1)
                    if not raw or len(raw)>1024*1024 or not raw.endswith(b"\n"):
                        return
                    response=json.loads(raw,object_pairs_hook=unique_object)
                    ident=response.get("id")
                    if ident is None:
                        self.responses.put_nowait(response)
                    else:
                        with self.pending_lock:
                            target=self.pending.get(ident)
                        if target is None:
                            raise ValueError("Unexpected model response identity")
                        target.put_nowait(response)
            except (OSError,ValueError,queue.Full,AttributeError):
                return
            finally:
                self.failed.set()
                with self.pending_lock:
                    for target in list(self.pending.values())+[self.responses]:
                        try:
                            target.put_nowait(None)
                        except queue.Full:
                            pass
        self.reader=threading.Thread(target=read,daemon=True)
        self.reader.start()
        try:
            if containment is not None:
                containment.assign(self.process.pid)
            self.process.stdin.write(b'{"start":true}\n')
            self.process.stdin.flush()
            ready=self.read(45)
            if ready.get("ready") is not True:
                raise ValueError("Model unavailable")
            self.identity=ready["model"]
            self.reranker_identity=ready.get("reranker")
        except Exception:
            self.close()
            raise

    def read(self,timeout):
        response=self.responses.get(timeout=timeout)
        if not isinstance(response,dict):
            raise ValueError("Invalid model frame")
        return response

    def invoke(self,method,value):
        ident=uuid.uuid4().hex
        raw=json.dumps({"id":ident,"method":method,"value":value},ensure_ascii=False,allow_nan=False).encode()+b"\n"
        if len(raw)>65536:
            raise ValueError("Model input frame bound")
        target=queue.Queue(maxsize=1)
        with self.pending_lock:
            if self.failed.is_set() or len(self.pending)>=self.parallel_slots:
                raise ValueError("Model unavailable or lane bound exceeded")
            self.pending[ident]=target
        try:
            with self.write_lock:
                self.process.stdin.write(raw)
                self.process.stdin.flush()
            response=target.get(timeout=2)
            if not isinstance(response,dict) or response.get("id")!=ident or "error" in response:
                raise ValueError("Model operation failed")
            return response["vector"]
        except Exception:
            self.close()
            raise
        finally:
            with self.pending_lock:
                self.pending.pop(ident,None)

    def query(self,value):
        return self.invoke("query",value)

    def passages(self,value):
        return self.batches("passages",value)

    def rerank(self,value):
        return self.batches("rerank",value["documents"],query=value["query"])

    def batches(self,method,documents,query=None):
        results=[]
        pending=[]
        size=len((query or "").encode())+128
        for document in documents:
            cost=len(json.dumps(document,ensure_ascii=False).encode())+2
            if pending and (size+cost>60000 or len(pending)>=8):
                results.extend(self.invoke(method,{"query":query,"documents":pending} if query is not None else pending))
                pending=[]
                size=len((query or "").encode())+128
            pending.append(document)
            size+=cost
        if pending:
            results.extend(self.invoke(method,{"query":query,"documents":pending} if query is not None else pending))
        return results

    def close(self):
        with self.close_lock:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=5)
            self.reader.join(timeout=1)
            if not self.process.stdin.closed:
                self.process.stdin.close()
            if not self.process.stdout.closed:
                self.process.stdout.close()


class QueryModels(ModelPool):
    """Compatibility name for the adaptive foreground pool."""
    def __init__(self,cache,environment,budget):
        super().__init__(lambda:ModelProcess(cache,environment,threads=1),budget,"foreground")


class MultiplexBroker:
    def __init__(self,binary,config,environment=None,maintenance=False,on_mutation=None):
        self.on_mutation=on_mutation
        self.temporary=None
        if maintenance:
            self.temporary=tempfile.TemporaryDirectory(prefix="memory-index-host-")
            host=json.loads(Path(config).read_text(encoding="utf-8"),object_pairs_hook=unique_object)
            host["read_workers"]=1
            config=Path(self.temporary.name)/"host.json"
            config.write_text(json.dumps(host),encoding="utf-8")
        try:
            broker_environment=dict(environment or os.environ)
            broker_environment["RAYON_NUM_THREADS"]="1"
            self.client=BrokerClient(binary,config,"chat-0",broker_environment)
        except Exception:
            if self.temporary:
                self.temporary.cleanup()
            raise
        self.pending={}
        self.submitted=set()
        self.lock=threading.Lock()
        self.write_lock=threading.Lock()
        self.session_locks={s["id"]:threading.Lock() for s in json.loads(Path(config).read_text(encoding="utf-8"),object_pairs_hook=unique_object)["sessions"]}
        self.stopped=threading.Event()
        self.reader=threading.Thread(target=self.pump,daemon=True)
        self.reader.start()

    def pump(self):
        while not self.stopped.is_set():
            try:
                raw=self.client.responses.get(timeout=.1)
            except queue.Empty:
                continue
            try:
                if not raw.endswith(b"\n") or len(raw)>1024*1024:
                    raise ValueError("Invalid broker frame")
                response=json.loads(raw,object_pairs_hook=unique_object)
                key=(response.get("session"),response.get("id"))
                with self.lock:
                    target=self.pending.get(key)
                if target is not None:
                    target.put_nowait(response)
            except (ValueError,queue.Full,TypeError):
                self.stopped.set()
        with self.lock:
            for target in self.pending.values():
                try:
                    target.put_nowait(None)
                except queue.Full:
                    pass

    def exchange(self,request):
        lock=self.session_locks.get(request.get("session"))
        if lock is None:
            return {"session":request.get("session"),"id":request.get("id"),"error":"invalid_request_or_session","outcome_unknown":False}
        key=(request["session"],request["id"])
        with self.lock:
            if key in self.submitted:
                raise ValueError("Duplicate in-flight request")
            self.submitted.add(key)
        try:
            if not lock.acquire(timeout=5):
                return {"session":request["session"],"id":request["id"],"error":"session_queue_timeout","outcome_unknown":False}
            try:
                return self.exchange_locked(request)
            finally:
                lock.release()
        finally:
            with self.lock:
                self.submitted.discard(key)

    def exchange_locked(self,request):
        key=(request["session"],request["id"])
        raw=json.dumps(request,separators=(",",":"),allow_nan=False).encode()+b"\n"
        if len(raw)>65536:
            raise ValueError("Request bound exceeded")
        target=queue.Queue(maxsize=1)
        with self.lock:
            if self.stopped.is_set() or key in self.pending:
                raise ValueError("Broker unavailable or duplicate request")
            self.pending[key]=target
        try:
            with self.write_lock:
                self.client.process.stdin.write(raw)
                self.client.process.stdin.flush()
            response=target.get(timeout=45)
            if response is None:
                raise ValueError("Broker stopped")
            return response
        finally:
            with self.lock:
                self.pending.pop(key,None)

    def admin(self,session,action,arguments):
        request={"session":session,"id":uuid.uuid4().hex,"operation":"admin",
                 "arguments":{"action":action,"arguments":arguments}}
        response=self.exchange(request)
        if "error" in response:
            raise ValueError("Index maintenance rejected")
        if self.on_mutation is not None and (response.get("lane")=="write" or interactive_request_is_write(request)):
            self.on_mutation(session,action,arguments)
        return response["result"]

    def close(self):
        self.stopped.set()
        self.reader.join(timeout=1)
        self.client.close()
        if self.temporary:
            self.temporary.cleanup()


class Embeddings:
    """Bound inference and deduplicate queries; timed-out work retains its permit."""
    def __init__(self,model,workers=1,cache_bytes=4*1024**2,max_entries=256):
        self.model=model
        self.capacity=threading.Semaphore(workers)
        self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        self.cache=OrderedDict()
        self.cache_bytes=cache_bytes
        self.max_entries=max_entries
        self.cached_bytes=0
        self.memory_pressure=False
        self.cache_records={}
        self.inflight_records={}
        self.revoked=set()
        self.inflight={}
        self.lock=threading.Lock()
        self.metrics={"cache_hit":0,"busy":0,"unavailable":0,"deadline":0}

    def run(self,method,value,timeout,partition="",record_ids=(),diagnostics=None):
        diagnostics={} if diagnostics is None else diagnostics
        diagnostics.clear()
        diagnostics.update(reason="ready")
        if method=="rerank":
            return self.rerank(value,timeout,partition,record_ids,diagnostics)
        identity=getattr(self.model,"reranker_identity",None) if method=="rerank" else self.model.identity
        # Cache scores, never candidate payloads; partition also prevents cross-project reuse.
        digest=hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True).encode()).hexdigest()
        created=False
        with self.lock:
            key=(identity,partition,method,digest) if method in {"query","rerank"} else None
            if key in self.revoked:
                diagnostics.update(reason="revoked")
                self.metrics["busy"]+=1
                return None
            if identity is None:
                diagnostics.update(reason="model_not_ready")
                self.metrics["unavailable"]+=1
                return None
            if key is not None and key in self.cache:
                # Identical scores can serve changed record IDs, but invalidation must track them.
                self.cache_records[key]=frozenset(record_ids)
                self.metrics["cache_hit"]+=1
                self.metrics[method+"_cache_hit"]=self.metrics.get(method+"_cache_hit",0)+1
                self.cache.move_to_end(key)
                return list(self.cache[key])
            future=self.inflight.get(key) if key is not None else None
            if future is None:
                if not self.capacity.acquire(blocking=False):
                    diagnostics.update(reason="executor_busy")
                    self.metrics["busy"]+=1
                    return None
                try:
                    future=self.pool.submit(getattr(self.model,method),value)
                except Exception:
                    self.capacity.release()
                    raise
                if key is not None:
                    self.inflight[key]=future
                    self.inflight_records[key]=frozenset(record_ids)
                created=True
        if created:
            def complete(done):
                try:
                    result=done.result()
                except Exception:
                    result=None
                with self.lock:
                    if key is not None:
                        self.inflight.pop(key,None)
                        dependencies=self.inflight_records.pop(key,frozenset())
                        if result is not None and key not in self.revoked:
                            self.cache[key]=tuple(result)
                            self.cache_records[key]=dependencies
                            self.cached_bytes+=1024+32*len(result)
                            self.cache.move_to_end(key)
                            self.trim_locked()
                        self.revoked.discard(key)
                self.capacity.release()
            future.add_done_callback(complete)
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError as exc:
            diagnostics.update(getattr(exc,"diagnostic",{"reason":"inference_deadline"}))
            with self.lock:
                self.metrics["deadline"]+=1
            return None
        except Exception:
            diagnostics.update(reason="model_error")
            with self.lock:
                self.metrics["unavailable"]+=1
            return None

    def rerank(self,value,timeout,partition,record_ids,diagnostics=None):
        diagnostics={} if diagnostics is None else diagnostics
        identity=getattr(self.model,"reranker_identity",None)
        documents=value["documents"]
        if identity is None or not documents:
            diagnostics.update(reason="model_not_ready" if identity is None else "no_documents")
            return None
        if record_ids and len(record_ids)!=len(documents):
            raise ValueError("Reranker record identity count mismatch")
        keys=[(identity,partition,"rerank",hashlib.sha256(json.dumps(
            [value["query"],document,record_ids[i] if record_ids else None],ensure_ascii=True).encode()).hexdigest())
            for i,document in enumerate(documents)]
        waiting={}
        missing={}
        with self.lock:
            if any(key in self.revoked for key in keys):
                diagnostics.update(reason="revoked")
                self.metrics["busy"]+=1
                return None
            for i,key in enumerate(keys):
                if key in self.cache:
                    done=concurrent.futures.Future()
                    done.set_result(self.cache[key][0])
                    waiting[key]=done
                    self.cache.move_to_end(key)
                    self.metrics["rerank_score_cache_hit"]=self.metrics.get("rerank_score_cache_hit",0)+1
                elif key in self.inflight:
                    waiting[key]=self.inflight[key]
                else:
                    missing[key]=i
            if missing:
                budget=getattr(self.model,"budget",None)
                if waiting and budget is not None and budget.current().get("pressured"):
                    partial=[waiting[key].result() if key in waiting and waiting[key].done() else None for key in keys]
                    if any(score is not None for score in partial):
                        # Native selection still revalidates every returned version and source.
                        self.metrics["pressure_partial"]=self.metrics.get("pressure_partial",0)+1
                        diagnostics.update(reason="pressure_partial")
                        return partial
                if not self.capacity.acquire(blocking=False):
                    diagnostics.update(reason="executor_busy")
                    self.metrics["busy"]+=1
                    return [waiting[key].result() if key in waiting and waiting[key].done() else None for key in keys]
                for key,i in missing.items():
                    waiting[key]=concurrent.futures.Future()
                    self.inflight[key]=waiting[key]
                    self.inflight_records[key]=frozenset([record_ids[i]]) if record_ids else frozenset()
                try:
                    future=self.pool.submit(self.model.rerank,{"query":value["query"],
                        "documents":[documents[i] for i in missing.values()]})
                except Exception:
                    for key in missing:
                        self.inflight.pop(key,None)
                        self.inflight_records.pop(key,None)
                    self.capacity.release()
                    raise
            else:
                self.metrics["cache_hit"]+=1
                self.metrics["rerank_cache_hit"]=self.metrics.get("rerank_cache_hit",0)+1
        if missing:
            def complete(done):
                failure=None
                try:
                    result=done.result()
                    if len(result)!=len(missing) or any(not isinstance(v,(int,float)) or not math.isfinite(v) for v in result):
                        raise ValueError("Reranker score count mismatch")
                except Exception as exc:
                    failure=getattr(exc,"diagnostic",{"reason":"model_error"})
                    result=[None]*len(missing)
                delivered=[]
                with self.lock:
                    for key,score in zip(missing,result):
                        self.inflight.pop(key,None)
                        dependencies=self.inflight_records.pop(key,frozenset())
                        if key in self.revoked:
                            score=None
                        if score is not None:
                            self.cache[key]=(score,)
                            self.cache_records[key]=dependencies
                            self.cached_bytes+=1056
                            self.cache.move_to_end(key)
                        self.revoked.discard(key)
                        delivered.append((waiting[key],score))
                    self.trim_locked()
                for target,score in delivered:
                    target.memory_failure=failure
                    target.set_result(score)
                self.capacity.release()
            future.add_done_callback(complete)
        deadline=time.monotonic()+timeout
        try:
            results=[waiting[key].result(timeout=max(0,deadline-time.monotonic())) for key in keys]
            for key in keys:
                failure=getattr(waiting[key],"memory_failure",None)
                if failure:
                    diagnostics.update(failure)
                    break
            return results
        except concurrent.futures.TimeoutError:
            diagnostics.update(reason="inference_deadline")
            with self.lock:
                self.metrics["deadline"]+=1
            return [waiting[key].result() if waiting[key].done() else None for key in keys]

    def trim_locked(self):
        limit=min(self.cache_bytes,1024**2) if self.memory_pressure else self.cache_bytes
        while self.cache and (len(self.cache)>self.max_entries or self.cached_bytes>limit):
            key,value=self.cache.popitem(last=False)
            self.cache_records.pop(key,None)
            self.cached_bytes-=1024+32*len(value)
            if self.memory_pressure:
                self.metrics["pressure_evictions"]=self.metrics.get("pressure_evictions",0)+1

    def set_memory_pressure(self,pressured):
        # These bounded entries contain vectors/scores, not remembered payloads.
        # Keep a small hot set usable when model replicas must be unloaded.
        with self.lock:
            self.memory_pressure=bool(pressured)
            self.trim_locked()

    def invalidate(self,partition,record_ids=None,methods=None):
        with self.lock:
            def matches(key,dependencies):
                return key[1]==partition and (methods is None or key[2] in methods) and (record_ids is None or bool(dependencies.intersection(record_ids)))
            for key in [k for k in self.cache if matches(k,self.cache_records.get(k,frozenset()))]:
                self.cached_bytes-=1024+32*len(self.cache.pop(key))
                self.cache_records.pop(key,None)
            self.revoked.update(k for k in self.inflight if matches(k,self.inflight_records.get(k,frozenset())))
    def close(self):
        self.pool.shutdown(wait=True,cancel_futures=True)
        with self.lock:
            self.cache.clear()
            self.cache_records.clear()
            self.cached_bytes=0
        if isinstance(self.model,(ModelProcess,ModelPool)):
            self.model.close()


def _file_fingerprint(path):
    """Return a cheap, payload-free disk change fingerprint for a vault or WAL file."""
    path=Path(path)
    try:
        st=path.stat()
    except OSError:
        return None
    head=b""
    tail=b""
    try:
        with path.open("rb") as stream:
            head=stream.read(100)
            if st.st_size>100:
                stream.seek(max(0,st.st_size-64))
                tail=stream.read(64)
    except OSError:
        return None
    return (st.st_mtime_ns,st.st_size,hashlib.sha256(head+tail).digest())


def _vault_fingerprint(database_path):
    if not database_path:
        return None
    base=str(database_path)
    return (_file_fingerprint(base),_file_fingerprint(base+"-wal"))


def _extract_packet_records(response):
    """Extract (source_paths, earliest_valid_to_epoch) from a compact recall tool response."""
    result=response.get("result") if isinstance(response,dict) else None
    tool_result=result.get("result") if isinstance(result,dict) else None
    if not isinstance(tool_result,dict):
        return None,None
    text=""
    for item in tool_result.get("content",[]):
        if isinstance(item,dict) and item.get("type")=="text" and isinstance(item.get("text"),str):
            text+=item["text"]
    if not text:
        return None,None
    try:
        body=json.loads(text)
    except json.JSONDecodeError:
        return None,None
    if not isinstance(body,dict) or not isinstance(body.get("packet"),str):
        return None,None
    lines=body["packet"].splitlines()
    if len(lines)<2 or not lines[0].startswith("Memory data; "):
        return None,None
    try:
        shared=json.loads(lines[0].split("; ",1)[1])
    except (IndexError,json.JSONDecodeError):
        return None,None
    if not isinstance(shared,dict):
        return None,None
    sources=[]
    earliest_valid_to=None
    for line in lines[1:-1]:
        if not line.strip():
            continue
        try:
            row=json.loads(line)
        except json.JSONDecodeError:
            return None,None
        if not isinstance(row,dict):
            return None,None
        merged={**shared,**row}
        source=merged.get("source")
        if isinstance(source,str) and source:
            sources.append((source,merged.get("source_hash")))
        valid_to=merged.get("valid_to")
        if isinstance(valid_to,str) and valid_to:
            try:
                parsed=datetime.fromisoformat(valid_to.replace("Z","+00:00"))
                if parsed.tzinfo is None:
                    parsed=parsed.replace(tzinfo=timezone.utc)
                epoch=parsed.timestamp()
                if earliest_valid_to is None or epoch<earliest_valid_to:
                    earliest_valid_to=epoch
            except ValueError:
                return None,None
    return sources,earliest_valid_to


def _hash_bound_source(root,rel):
    """Safely read a bounded relative file under root (no symlinks/reparse points) and return its SHA-256."""
    from pathlib import PurePosixPath
    relative_path(rel)
    path=root
    for part in PurePosixPath(rel).parts:
        path=path/part
        info=path.lstat()
        if path.is_symlink() or getattr(info,"st_file_attributes",0)&0x400:
            raise ValueError("source links are not supported")
    resolved=path.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("source is outside the selected root")
    with resolved.open("rb") as stream:
        raw=read_bounded(stream,MAX_SOURCE)
    if not raw:
        raise ValueError("empty source")
    return hashlib.sha256(raw).digest()


def _snapshot_sources(session,paths):
    """Hash every bound source file under the session's source_root safely (no symlinks)."""
    root_path=session.get("source_root")
    if not root_path:
        return None
    try:
        reader=SourceRoot(root_path,redact_secrets=False)
    except (OSError,ValueError):
        return None
    snapshot=[]
    for rel in sorted(set(paths)):
        try:
            raw=reader.read(rel)
        except (OSError,ValueError,SystemExit,UnicodeError):
            return None
        snapshot.append((rel,hashlib.sha256(raw).digest()))
    return tuple(snapshot)


def _sources_still_fresh(session,snapshot):
    if not snapshot:
        return True
    root_path=session.get("source_root")
    if not root_path:
        return False
    try:
        root=Path(root_path).resolve(strict=True)
        if not root.is_dir():
            return False
    except OSError:
        return False
    for rel,expected_digest in snapshot:
        try:
            if _hash_bound_source(root,rel)!=expected_digest:
                return False
        except (OSError,ValueError,SystemExit):
            return False
    return True


class RecallPacketCache:
    """Bounded, source-freshness-verified, DB-guarded cache for repeated recall packets.

    Entries are partitioned by session, scope, arguments and model identities.
    Every cache hit rechecks TTL, database/WAL fingerprint and bound source bytes
    before returning, and entries are invalidated on any write or memory pressure.
    """
    def __init__(self,database_path=None,*,max_entries=128,max_bytes=2*1024**2,ttl_seconds=60.0,
                 clock=time.monotonic,wall_clock=time.time):
        self.database_path=database_path
        self.max_entries=max(1,int(max_entries))
        self.max_bytes=max(65536,int(max_bytes))
        self.ttl_seconds=float(ttl_seconds)
        self.clock=clock
        self.wall_clock=wall_clock
        self.lock=threading.Lock()
        self.entries=OrderedDict()
        self.cached_bytes=0
        self.generations={}
        self.memory_pressure=False
        self.metrics={"hits":0,"misses":0,"stores":0,"evictions":0,"invalidations":0,"stale_rejections":0}

    def generation(self,scope):
        with self.lock:
            return self.generations.get(scope,0)

    def vault_state(self):
        return _vault_fingerprint(self.database_path)

    def key(self,session_id,scope,tool_name,arguments,model_identity,reranker_identity):
        digest=hashlib.sha256(json.dumps(arguments,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()
        return (session_id,scope,tool_name,digest,model_identity,reranker_identity)

    def get(self,key,session):
        scope=key[1]
        now_mono=self.clock()
        now_wall=self.wall_clock()
        with self.lock:
            entry=self.entries.get(key)
            if entry is None:
                self.metrics["misses"]+=1
                return None
            if now_mono>=entry["expires_mono"] or (entry["expires_wall"] is not None and now_wall>=entry["expires_wall"]):
                self._pop_locked(key)
                self.metrics["evictions"]+=1
                self.metrics["misses"]+=1
                return None
            expected_gen=self.generations.get(scope,0)
            entry_db=entry["db_state"]
            entry_sources=entry["sources"]
            response=copy.deepcopy(entry["response"])
            telemetry=copy.deepcopy(entry["telemetry"])
        # Verify disk state outside the cache lock so I/O never blocks other scopes.
        if entry_db is not None and self.vault_state()!=entry_db:
            self.invalidate(scope)
            with self.lock:
                self.metrics["misses"]+=1
            return None
        if not _sources_still_fresh(session,entry_sources):
            with self.lock:
                if key in self.entries:
                    self._pop_locked(key)
                self.metrics["stale_rejections"]+=1
                self.metrics["misses"]+=1
            return None
        with self.lock:
            if self.generations.get(scope,0)!=expected_gen or key not in self.entries:
                self.metrics["misses"]+=1
                return None
            self.entries.move_to_end(key)
            self.metrics["hits"]+=1
        return response,telemetry

    def put(self,key,session,response,telemetry,*,expected_generation,db_state_before,verified_source_paths=None):
        scope=key[1]
        if self.memory_pressure:
            return False
        if not isinstance(response,dict) or "error" in response:
            return False
        result=response.get("result")
        if not isinstance(result,dict) or "error" in result:
            return False
        vector_state=telemetry.get("vector_state")
        reranker_state=telemetry.get("reranker_state")
        if vector_state not in {"ready","unavailable"}:
            return False
        if reranker_state not in {None,"ready","no_eligible_candidates","unavailable_exact_only"}:
            return False
        if telemetry.get("excluded_inactive_or_unfresh",0):
            return False
        parsed_sources,earliest_valid_to=_extract_packet_records(response)
        if parsed_sources is None:
            return False
        now_wall=self.wall_clock()
        if earliest_valid_to is not None and earliest_valid_to<=now_wall+1.0:
            return False
        source_paths=list(verified_source_paths or [])
        for path,_ in parsed_sources:
            if path not in source_paths:
                source_paths.append(path)
        if not source_paths:
            # Never cache empty or unbound packets: restored source files on disk
            # would otherwise not trigger revalidation.
            return False
        source_snapshot=_snapshot_sources(session,source_paths)
        if source_snapshot is None:
            return False
        # Verify the vault did not change between pre-call snapshot and post-call source read.
        db_state_after=self.vault_state()
        if db_state_before is not None and db_state_after!=db_state_before:
            return False
        clean_response=copy.deepcopy(response)
        clean_response.pop("semantic_host",None)
        clean_telemetry=copy.deepcopy(telemetry)
        size=len(json.dumps(clean_response,ensure_ascii=False,separators=(",",":")).encode())
        if size>self.max_bytes:
            return False
        entry={
            "response":clean_response,
            "telemetry":clean_telemetry,
            "sources":source_snapshot,
            "db_state":db_state_after,
            "expires_mono":self.clock()+self.ttl_seconds,
            "expires_wall":earliest_valid_to,
            "size":size,
        }
        with self.lock:
            if self.memory_pressure or self.generations.get(scope,0)!=expected_generation:
                return False
            if key in self.entries:
                self._pop_locked(key)
            self.entries[key]=entry
            self.cached_bytes+=size
            self.entries.move_to_end(key)
            self.metrics["stores"]+=1
            self._trim_locked()
        return True

    def _pop_locked(self,key):
        entry=self.entries.pop(key,None)
        if entry is not None:
            self.cached_bytes=max(0,self.cached_bytes-entry["size"])
        return entry

    def _trim_locked(self):
        limit=0 if self.memory_pressure else self.max_bytes
        while self.entries and (len(self.entries)>self.max_entries or self.cached_bytes>limit):
            _,entry=self.entries.popitem(last=False)
            self.cached_bytes=max(0,self.cached_bytes-entry["size"])
            self.metrics["evictions"]+=1

    def set_memory_pressure(self,pressured):
        with self.lock:
            self.memory_pressure=bool(pressured)
            if self.memory_pressure:
                self._trim_locked()

    def invalidate(self,scope=None):
        with self.lock:
            if scope is None:
                scopes={key[1] for key in self.entries} | set(self.generations)
                for item in scopes:
                    self.generations[item]=self.generations.get(item,0)+1
                removed=len(self.entries)
                self.entries.clear()
                self.cached_bytes=0
            else:
                self.generations[scope]=self.generations.get(scope,0)+1
                keys=[key for key in self.entries if key[1]==scope]
                removed=len(keys)
                for key in keys:
                    self._pop_locked(key)
            self.metrics["invalidations"]+=1
        return removed

    def snapshot(self):
        with self.lock:
            return {
                **self.metrics,
                "entries":len(self.entries),
                "scopes":len({key[1] for key in self.entries}),
                "bytes":self.cached_bytes,
            }

    def close(self):
        with self.lock:
            self.entries.clear()
            self.cached_bytes=0


class MemoryHost:
    def __init__(self,binary,config,cache,environment=None,model=None,resource_policy=None,code_providers=None):
        configuration=json.loads(Path(config).read_text(encoding="utf-8"),object_pairs_hook=unique_object)
        self.sessions={s["id"]:s for s in configuration["sessions"]}
        self.code_providers=dict(code_providers or {})
        reranker_name=(environment or os.environ).get("MEMORYCORE_AI_RERANKER",DEFAULT_RERANKER_NAME)
        embedding_profile=(environment or os.environ).get("MEMORYCORE_AI_EMBEDDING_PROFILE","bge-int8")
        if model is None:
            if reranker_name not in {RERANKER_NAME,FAST_RERANKER_NAME,"mixedbread-ai/mxbai-rerank-xsmall-v1"}:
                raise ValueError("Unreviewed host reranker")
            if embedding_profile not in {"bge-int8","bge-legacy"}:
                raise ValueError("Unreviewed host embedding profile")
        policy=dict(resource_policy or {})
        self.defer_index_on_interactive=bool(policy.pop("defer_index_on_interactive",True))
        self.rerank_deadline_seconds=float(policy.pop("rerank_deadline_seconds",.25))
        if not 0 < self.rerank_deadline_seconds <= .25:
            raise ValueError("Invalid rerank deadline")
        packet_cache_ttl=float(policy.pop("packet_cache_ttl_seconds",60.0))
        packet_cache_entries=int(policy.pop("packet_cache_entries",128))
        if packet_cache_ttl < 0 or packet_cache_entries < 0:
            raise ValueError("Invalid packet cache configuration")
        self.interactive_lock=threading.Lock()
        self.interactive_inflight=0
        self.interactive_writes=0
        self.packet_cache=(RecallPacketCache(
            configuration.get("database"),
            max_entries=packet_cache_entries,
            ttl_seconds=packet_cache_ttl,
        ) if packet_cache_ttl > 0 and packet_cache_entries > 0 else None)
        self.budget=ResourceBudget(**policy)
        # Inference must leave headroom for the broker and host inside the total budget.
        self.containment=InferenceLimits(self.budget.cpu_percent*.8,self.budget.current().get("memory_limit_bytes",0),
            memory_provider=lambda:self.budget.current().get("memory_limit_bytes",0))
        self.broker=None
        try:
            broker_environment=dict(environment or os.environ)
            readers=configuration.get("read_workers",2)
            index_budget=max(8*1024**2,min(512*1024**2,self.budget.current().get("memory_limit_bytes",256*1024**2)//5//max(1,readers)))
            broker_environment["MEMORYCORE_AI_INDEX_CACHE_BYTES"]=str(index_budget)
            self.sqlite_cache_bytes=sqlite_cache_budget(self.budget.current().get("memory_limit_bytes",0),readers)
            broker_environment["MEMORYCORE_AI_SQLITE_CACHE_BYTES"]=str(self.sqlite_cache_bytes)
            self.broker=MultiplexBroker(binary,config,broker_environment,on_mutation=self._on_broker_mutation)
            self.maintenance=self.broker
        except Exception:
            if self.broker:
                self.broker.close()
            self.budget.close()
            self.containment.close()
            raise
        self.stop=threading.Event()
        self.index_wake=threading.Event()
        self.scope_polling=ScopePolling()
        self.index_sessions=[]
        self.index_errors=0
        self.embeddings=None
        self.background=None
        self.shared_models=None
        self.configured_scopes=set()
        self.retention_inactive_scopes=set()
        self.index_metrics={"batches":0,"stored":0,"stale":0,"failed":0,"deferred":0,
                            "status_polls":0,"claims":0,"commit_batches":0,"interactive_pauses":0}
        self.index_latency=IndexLatency()
        self.index_stages=IndexStages()
        self.pending_batches={}
        self.passage_cache=OrderedDict()
        self.passage_generation={}
        self.passage_lock=threading.Lock()
        self.index_executor=concurrent.futures.ThreadPoolExecutor(max_workers=self.budget.current()["worker_ceiling"])
        self.verification=VerificationJobs(binary,configuration,broker_environment,self.budget,self.containment)
        self.index_startup_error=None
        try:
            allowed={"PATH","PYTHONPATH","SYSTEMROOT","WINDIR","TEMP","TMP","USERPROFILE","HOME","HOMEDRIVE","HOMEPATH","LOCALAPPDATA","APPDATA"}
            model_environment={key:value for key,value in (environment or os.environ).items() if key.upper() in allowed}
            model_environment["HF_HUB_DISABLE_IMPLICIT_TOKEN"]="1"
            if model is None:
                parallel_slots=max(2,min(8,self.budget.current()["inference_limit"]))
                self.shared_models=SharedModels(lambda:ModelProcess(cache,model_environment,threads=1,
                    containment=self.containment,rerank=True,parallel_slots=parallel_slots,reranker_name=reranker_name,
                    embedding_profile=embedding_profile),max_lanes=parallel_slots,budget=self.budget)
            foreground=ModelPool(lambda: model,self.budget,"foreground",shared=self.shared_models)
            self.embeddings=Embeddings(foreground,workers=self.budget.current()["worker_ceiling"] if model is None else 1,
                cache_bytes=max(4*1024**2,min(32*1024**2,self.budget.current().get("memory_limit_bytes",0)//100)),max_entries=4096)
            if any(s.get("allow_admin") and s.get("generate_memories",True) for s in self.sessions.values()):
                self.background=ModelPool(lambda: model,self.budget,"background",shared=self.shared_models)
            self.configure_scopes()
        except Exception as exc:
            self.index_errors+=1
            self.index_startup_error=type(exc).__name__
        self.indexer=threading.Thread(target=self.index_loop,daemon=True)
        self.indexer.start()
        self.retention_errors=0
        self.retention_ticks=0
        self.retention_worker=threading.Thread(target=self.retention_loop,daemon=True)
        self.retention_worker.start()

    def _on_broker_mutation(self,session_id,action,arguments):
        if action in {"vector-claim","vector-release","vector-put"}:
            return
        scope=self.sessions.get(session_id,{}).get("scope")
        if scope:
            if getattr(self,"packet_cache",None) is not None:
                self.packet_cache.invalidate(scope)
            if action in {"purge","lifecycle","chat-event","project-event","archive-cleanup","prune","import","replace-source"}:
                self.invalidate_scope(scope)

    def invalidate_scope(self,scope):
        if getattr(self,"packet_cache",None) is not None:
            self.packet_cache.invalidate(scope)
        if self.embeddings:
            self.embeddings.invalidate(scope,methods={"rerank"})
        with self.passage_lock:
            self.passage_generation[scope]=self.passage_generation.get(scope,0)+1
            for key in [k for k in self.passage_cache if k[0]==scope]:
                self.passage_cache.pop(key)

    def retention_loop(self):
        # Separate from inference: quota, disabled generation and model pressure
        # must not prevent deletion. One authorised session per project scope.
        sessions={}
        for session in self.sessions.values():
            if session.get("allow_admin"):
                sessions.setdefault(session["scope"],session["id"])
        due={scope:0.0 for scope in sessions}
        while not self.stop.is_set():
            for scope,session in sessions.items():
                if self.stop.is_set():
                    break
                if time.monotonic()<due[scope]:
                    continue
                try:
                    receipt=self.maintenance.admin(session,"archive-cleanup",{})
                    self.retention_ticks+=1
                    if receipt.get("project_state") in {"archived","deleted","unknown"}:
                        self.retention_inactive_scopes.add(scope)
                    elif receipt.get("project_state")=="active":
                        self.retention_inactive_scopes.discard(scope)
                    if receipt.get("pending") or receipt.get("removed"):
                        self.invalidate_scope(scope)
                    due[scope]=time.monotonic()+(.1 if receipt.get("pending") else 60.0)
                except Exception:
                    self.retention_errors+=1
                    due[scope]=time.monotonic()+5.0
            delay=max(.1,min((when-time.monotonic() for when in due.values()),default=60.0))
            self.stop.wait(delay)

    def configure_scopes(self):
        identity=self.embeddings.model.identity if self.embeddings else None
        if identity is None or self.background is None or self.background.identity!=identity:
            return
        for session in self.sessions.values():
            if session["scope"] in self.retention_inactive_scopes:
                continue
            if session.get("allow_admin") and session.get("generate_memories",True) and session["scope"] not in self.configured_scopes:
                status=self.maintenance.admin(session["id"],"vector-status",{})
                if status["configured"] and (status["model"]!=identity or status["dimensions"]!=384):
                    self.index_errors+=1
                    self.configured_scopes.add(session["scope"])
                    continue
                # Idempotent configure also upgrades the derived-index schema.
                self.maintenance.admin(session["id"],"vector-configure",{"model":identity,"dimensions":384})
                self.index_sessions.append(session["id"])
                self.configured_scopes.add(session["scope"])

    def finish_batches(self):
        for future,(session,jobs) in list(self.pending_batches.items()):
            if not future.done():
                continue
            self.pending_batches.pop(future)
            batch=jobs["jobs"]
            failed=False
            try:
                vectors=future.result()
                if len(vectors)!=len(batch):
                    raise ValueError("Embedding count mismatch")
                items=[{key:job[key] for key in ("id","checksum","lease")} | {"vector":vector}
                       for job,vector in zip(batch,vectors)]
                for group in vector_write_batches(items):
                    with self.index_stages.measure("put"):
                        receipt=self.maintenance.admin(session,"vector-put",{"model":jobs["model"],"items":group})
                    self.index_metrics["commit_batches"]+=1
                    self.index_metrics["stored"]+=receipt["stored"]
                    self.index_metrics["stale"]+=receipt["stale"]
                    if receipt["stored"] and getattr(self,"packet_cache",None) is not None:
                        scope=self.sessions.get(session,{}).get("scope")
                        if scope:
                            self.packet_cache.invalidate(scope)
                    self.index_latency.observe(receipt.get("indexing_enqueued_ms", [None]*receipt["stored"]),
                                               time.time_ns()//1_000_000)
                    if receipt["stale"]:
                        stale_ids={item["id"] for item in group}
                        with self.passage_lock:
                            for key in [k for k in self.passage_cache if k[3] in stale_ids]:
                                self.passage_cache.pop(key)
                self.index_metrics["batches"]+=1
                continue
            except TimeoutError:
                self.index_metrics["deferred"]+=1
            except Exception:
                self.index_errors+=1
                self.index_metrics["failed"]+=1
                failed=True
            try:
                with self.index_stages.measure("release"):
                    self.maintenance.admin(session,"vector-release",{"items":[{"id":job["id"],"lease":job["lease"]} for job in batch],"failed":failed})
            except Exception:
                self.index_errors+=1

    def encode_batch(self,session,jobs):
        scope=self.sessions[session]["scope"]
        keys=[(scope,jobs["model"],hashlib.sha256(j["text"].encode()).hexdigest(),j["id"]) for j in jobs["jobs"]]
        with self.passage_lock:
            generation=self.passage_generation.get(scope,0)
            cached=[self.passage_cache.get(key) for key in keys]
        missing=[i for i,value in enumerate(cached) if value is None]
        if missing:
            with self.index_stages.measure("encode"):
                vectors=self.background.passages([jobs["jobs"][i]["text"] for i in missing])
            if len(vectors)!=len(missing):
                raise ValueError("Embedding count mismatch")
            with self.passage_lock:
                for i,vector in zip(missing,vectors):
                    cached[i]=vector
                    if self.passage_generation.get(scope,0)==generation:
                        self.passage_cache[keys[i]]=vector
                        self.passage_cache.move_to_end(keys[i])
                while len(self.passage_cache)>256:
                    self.passage_cache.popitem(last=False)
        return cached

    def _interactive_enter(self,request=None):
        lock=getattr(self,"interactive_lock",None)
        if lock is None:
            return False
        is_write=interactive_request_is_write(request)
        with lock:
            self.interactive_inflight+=1
            if is_write:
                self.interactive_writes+=1
        return is_write

    def _interactive_leave(self,is_write=False):
        lock=getattr(self,"interactive_lock",None)
        if lock is None:
            return
        with lock:
            self.interactive_inflight=max(0,self.interactive_inflight-1)
            if is_write and self.interactive_writes:
                self.interactive_writes-=1

    def _interactive_busy(self):
        lock=getattr(self,"interactive_lock",None)
        if lock is None:
            return False
        with lock:
            return bool(self.interactive_writes)

    def index_loop(self):
        cursor=0
        active_scopes=set()
        while not self.stop.is_set():
            # Clear before observing durable polling state and completed futures,
            # so a completion during this iteration can wake the following wait.
            self.index_wake.clear()
            self.finish_batches()
            state=self.budget.current()
            if self.embeddings:
                self.embeddings.set_memory_pressure(state["memory_pressure"])
            if getattr(self,"packet_cache",None) is not None:
                self.packet_cache.set_memory_pressure(state["memory_pressure"])
            # Index writes share the single durable writer with foreground
            # requests. Let an in-flight interactive exchange finish first so
            # maintenance cannot extend its writer queue; pending leases stay
            # durable and catch-up resumes as soon as the request burst ends.
            if getattr(self,"defer_index_on_interactive",True) and self._interactive_busy():
                self.index_metrics["interactive_pauses"]=self.index_metrics.get("interactive_pauses",0)+1
                self.stop.wait(.01)
                continue
            if state["pressured"]:
                if state["memory_pressure"] and self.embeddings:
                    with self.passage_lock:
                        self.passage_cache.clear()
                with self.index_stages.measure("pressure_wait"):
                    self.stop.wait(.1)
                continue
            try:
                self.configure_scopes()
                capacity=self.background.state()["resident"] if self.background else 0
                # Round-robin scopes; leases prevent duplicate batches within a scope.
                checked=0
                while self.index_sessions and len(self.pending_batches)<capacity and checked<max(capacity,len(self.index_sessions)):
                    session=self.index_sessions[cursor%len(self.index_sessions)]
                    cursor+=1
                    checked+=1
                    scope=self.sessions[session]["scope"]
                    if scope in getattr(self,"retention_inactive_scopes",set()):
                        continue
                    generation=self.scope_polling.due(scope)
                    if generation is None:
                        continue
                    # A successful claim is enough to keep draining this scope;
                    # count the durable queue again only after it becomes idle.
                    if scope not in active_scopes:
                        with self.index_stages.measure("status"):
                            status=self.maintenance.admin(session,"vector-status",{})
                        self.index_metrics["status_polls"]+=1
                        if status.get("pending",0)<=status.get("quarantined",0):
                            self.scope_polling.defer(scope,generation)
                            continue
                    with self.index_stages.measure("claim"):
                        jobs=self.maintenance.admin(session,"vector-claim",{})
                    self.index_metrics["claims"]+=1
                    if jobs["model"]!=self.background.identity:
                        raise ValueError("Index model mismatch")
                    if not jobs["jobs"]:
                        active_scopes.discard(scope)
                        self.scope_polling.defer(scope,generation,.05)
                        continue
                    active_scopes.add(scope)
                    self.submit_index_batch(session,jobs)
                if self.pending_batches and len(self.pending_batches)>=capacity:
                    self.background.demand.set()
            except Exception:
                self.index_errors+=1
            self.index_wake.wait(.01 if self.pending_batches else .5)
        self.index_executor.shutdown(wait=True,cancel_futures=True)
        self.finish_batches()

    def submit_index_batch(self,session,jobs):
        future=self.index_executor.submit(self.encode_batch,session,jobs)
        self.pending_batches[future]=(session,jobs)
        future.add_done_callback(lambda _:self.index_wake.set())

    def exchange(self,request):
        is_write=self._interactive_enter(request)
        try:
            return self._exchange(request)
        finally:
            self._interactive_leave(is_write)

    def _dispatch_code_context(self,request,session,outer,args):
        if not session or request.get("operation")!="call" or not isinstance(outer,dict) or not isinstance(args,dict):
            return None
        name=outer.get("name")
        if name=="memory" and "code_context" in args:
            if set(args)-{"code_context","provider"} or not isinstance(args.get("code_context"),str) or not isinstance(args.get("provider"),str):
                return None
            symbol,provider_name=args["code_context"],args["provider"]
        elif name=="code_context":
            if set(args)-{"symbol","provider"} or not isinstance(args.get("symbol"),str) or not isinstance(args.get("provider"),str):
                return None
            symbol,provider_name=args["symbol"],args["provider"]
        else:
            return None
        if not session.get("use_memories",True):
            return None
        session_map=self.code_providers.get(request.get("session"))
        provider=(session_map.get(provider_name) if isinstance(session_map,dict) else None)
        if provider is None or not hasattr(provider,"context"):
            return None
        try:
            packet=context_packet(provider,symbol,max_tokens=700)
            return {
                "session":request["session"],
                "id":request["id"],
                "result":{
                    "jsonrpc":"2.0",
                    "id":request["id"],
                    "result":{
                        "content":[{"type":"text","text":canonical(packet)}],
                        "isError":False,
                    },
                },
            }
        except Exception:
            return {
                "session":request["session"],
                "id":request["id"],
                "result":{
                    "jsonrpc":"2.0",
                    "id":request["id"],
                    "error":{"code":-32602,"message":"Request rejected by validation, scope, source freshness or response budget"},
                },
            }

    def _exchange(self,request):
        if (request.get("operation")=="admin" and isinstance(request.get("arguments"),dict)
                and request["arguments"].get("action") in ("verify-start","verify-status","verify-forget")):
            return self.verification.exchange(request)
        request=copy.deepcopy(request)
        session=self.sessions.get(request.get("session"),{})
        outer=request.get("arguments",{})
        args=outer.get("arguments",{}) if isinstance(outer,dict) else {}
        code_response=self._dispatch_code_context(request,session,outer,args)
        if code_response is not None:
            return code_response
        query=None
        if request.get("operation")=="call" and isinstance(args,dict):
            if outer.get("name")=="memory":
                query=args.get("recall")
            elif outer.get("name")=="memory_recall":
                query=args.get("query")
        enhanced=bool(session) and isinstance(query,str) and bool(query.strip()) and session.get("use_memories",True)
        if enhanced:
            try:
                check_text(query,maximum=4096)
            except (ValueError,SystemExit):
                enhanced=False
        # Metadata is owned by this host, never by the external caller.
        if isinstance(outer,dict) and isinstance(outer.get("_meta"),dict):
            outer["_meta"].pop("memory_embedding",None)
        telemetry={}
        timings={}
        admission={"query":{"reason":"model_not_ready"},"rerank":{"reason":"not_attempted"}}
        packet_cache=getattr(self,"packet_cache",None)
        cache_key=None
        cache_gen=None
        db_state_before=None
        model_id=self.embeddings.model.identity if self.embeddings else None
        reranker_id=getattr(self.embeddings.model,"reranker_identity",None) if self.embeddings else None
        if enhanced and packet_cache is not None:
            cache_key=packet_cache.key(request["session"],session["scope"],outer.get("name"),args,model_id,reranker_id)
            cache_gen=packet_cache.generation(session["scope"])
            db_state_before=packet_cache.vault_state()
            hit_start=time.perf_counter()
            cached=packet_cache.get(cache_key,session)
            if cached is not None:
                cached_response,cached_telemetry=cached
                cached_response["id"]=request["id"]
                if isinstance(cached_response.get("result"),dict):
                    cached_response["result"]["id"]=request["id"]
                cached_telemetry["packet_cache"]="hit"
                cached_response["semantic_host"]={
                    "indexing_scopes":len(self.index_sessions),"index_errors":self.index_errors,
                    "resource_limited":self.budget.current()["pressured"],
                    "foreground":self.embeddings.model.state() if self.embeddings else None,
                    "background":self.background.state() if self.background else None,
                    "embedding":dict(self.embeddings.metrics) if self.embeddings else {},
                    "index":dict(self.index_metrics,latency=self.index_latency.snapshot(),stages=self.index_stages.snapshot()),
                    "packet_cache":packet_cache.snapshot(),
                    "sqlite_cache_bytes_per_connection":self.sqlite_cache_bytes,
                    "retention":{"ticks":self.retention_ticks,"errors":self.retention_errors},
                    "resource_budget":self.budget.current(),
                    "model_runtimes":self.shared_models.state() if self.shared_models else None,
                    "retrieval":cached_telemetry,
                    "timing":{"encode_ms":0.0,"candidates_ms":0.0,"rerank_ms":0.0,
                              "final_ms":(time.perf_counter()-hit_start)*1000},
                }
                return cached_response
        if enhanced:
            meta=outer.setdefault("_meta",{})
            if not isinstance(meta,dict):
                raise ValueError("Invalid host metadata")
            embedding={"phase":"candidates","reranker":reranker_id}
            start=time.perf_counter()
            if self.embeddings and len(query.encode())<=4096:
                vector=self.embeddings.run("query",query,.15,session["scope"],diagnostics=admission["query"])
                if vector is not None:
                    embedding.update(model=self.embeddings.model.identity,vector=vector)
            timings["encode_ms"]=(time.perf_counter()-start)*1000
            meta["memory_embedding"]=embedding
            # The native layer normalises/validates this as a single read-only recall.
            preview=copy.deepcopy(request)
            preview["id"]=uuid.uuid4().hex
            start=time.perf_counter()
            response=self.broker.exchange(preview)
            deadline=time.perf_counter()+.3
            while ((response.get("result") if isinstance(response.get("result"),dict) else {}).get("memory_candidates") or {}).get("telemetry",{}).get("vector_state")=="warming" and time.perf_counter()<deadline:
                time.sleep(.01)
                preview["id"]=uuid.uuid4().hex
                response=self.broker.exchange(preview)
            timings["candidates_ms"]=(time.perf_counter()-start)*1000
            candidates=(response.get("result") if isinstance(response.get("result"),dict) else {}).get("memory_candidates")
            if candidates is None:
                # Do not repeat a failed read through a weaker retrieval path.
                response["id"]=request["id"]
                if isinstance(response.get("result"),dict):
                    response["result"]["id"]=request["id"]
                return response
            else:
                telemetry=candidates["telemetry"]
                scores=None
                start=time.perf_counter()
                documents=candidates["documents"]
                eligible=[i for i,item in enumerate(candidates["context"]["items"])
                          if item["similarity"] is None or item["similarity"]>=.55]
                if eligible and self.embeddings:
                    bounded=[documents[i] for i in eligible]
                    result=self.embeddings.run("rerank",{"query":query,"documents":bounded},self.rerank_deadline_seconds,session["scope"],
                        record_ids=[candidates["context"]["items"][i]["id"] for i in eligible],diagnostics=admission["rerank"])
                    if result is not None and len(result)==len(eligible):
                        partial=[None]*len(documents)
                        for i,score in zip(eligible,result):
                            partial[i]=score
                        if any(score is not None for score in partial):
                            scores=partial
                timings["rerank_ms"]=(time.perf_counter()-start)*1000
                scored=sum(score is not None for score in scores) if scores is not None else 0
                telemetry["reranker_state"]="ready" if scored==len(eligible) and eligible else "partial" if scored else "no_eligible_candidates" if not eligible else "unavailable_exact_only"
                telemetry["reranker_scored"]=scored
                telemetry["reranker_candidates"]=len(eligible)
                telemetry["admission"]=admission
                meta["memory_embedding"]={"phase":"select","selection":{key:candidates[key] for key in ("context","binding")} | {"scores":scores}}
        start=time.perf_counter()
        response=self.broker.exchange(request)
        if request.get("operation")=="admin" and outer.get("action")=="project-event" and isinstance(response.get("result"),dict) and response["result"].get("applied"):
            scope=session.get("scope")
            if args.get("state")=="active":
                self.retention_inactive_scopes.discard(scope)
            else:
                self.retention_inactive_scopes.add(scope)
        if "error" not in response and session:
            scope=session.get("scope")
            is_admin_mutation=(request.get("operation")=="admin" and outer.get("action") in {
                "purge","lifecycle","chat-event","project-event","archive-cleanup","prune","import","replace-source","batch"})
            is_call_mutation=(request.get("operation")=="call" and isinstance(args,dict) and (
                outer.get("name") in {"memory_forget","memory_accept"} or
                (outer.get("name")=="memory" and any(k in args for k in ("forget","accept")))))
            if is_admin_mutation or is_call_mutation:
                affected=({outer.get("arguments",{}).get("memory_id")}
                          if request.get("operation")=="admin" and outer.get("action") in {"purge","lifecycle"} else None)
                if scope and self.embeddings:
                    self.embeddings.invalidate(scope,record_ids=affected,methods={"rerank"})
                with self.passage_lock:
                    self.passage_generation[scope]=self.passage_generation.get(scope,0)+1
                    for key in [k for k in self.passage_cache if k[0]==scope and (affected is None or k[3] in affected)]:
                        self.passage_cache.pop(key)
            if response.get("lane")=="write":
                if packet_cache is not None and scope:
                    packet_cache.invalidate(scope)
                self.scope_polling.wake(session["scope"])
                self.index_wake.set()
        timings["final_ms"]=(time.perf_counter()-start)*1000
        if enhanced:
            if packet_cache is not None and cache_key is not None:
                # Only cache non-degraded results when the expected model tier ran.
                vector_ok=(telemetry.get("vector_state")=="ready" if model_id is not None
                           else telemetry.get("vector_state") in {"ready","unavailable"})
                rerank_ok=(telemetry.get("reranker_state") in {"ready","no_eligible_candidates"} if reranker_id is not None
                           else telemetry.get("reranker_state") in {None,"ready","no_eligible_candidates","unavailable_exact_only"})
                stored=False
                if vector_ok and rerank_ok:
                    stored=packet_cache.put(
                        cache_key,session,response,telemetry,
                        expected_generation=cache_gen,
                        db_state_before=db_state_before,
                        verified_source_paths=telemetry.get("verified_source_paths"),
                    )
                telemetry["packet_cache"]="miss" if stored else "bypass"
            response["semantic_host"]={"indexing_scopes":len(self.index_sessions),"index_errors":self.index_errors,
                "resource_limited":self.budget.current()["pressured"],
                "foreground":self.embeddings.model.state() if self.embeddings else None,
                "background":self.background.state() if self.background else None,
                "embedding":dict(self.embeddings.metrics) if self.embeddings else {},
                "index":dict(self.index_metrics,latency=self.index_latency.snapshot(),stages=self.index_stages.snapshot()),
                "packet_cache":packet_cache.snapshot() if packet_cache is not None else {},
                "sqlite_cache_bytes_per_connection":self.sqlite_cache_bytes,
                "retention":{"ticks":self.retention_ticks,"errors":self.retention_errors},
                "resource_budget":self.budget.current(),
                "model_runtimes":self.shared_models.state() if self.shared_models else None,
                "retrieval":telemetry,"timing":timings}
        return response

    def close(self):
        self.stop.set()
        self.verification.close()
        self.index_wake.set()
        self.indexer.join(timeout=5)
        self.retention_worker.join(timeout=5)
        self.broker.close()
        if getattr(self,"packet_cache",None) is not None:
            self.packet_cache.close()
        if self.embeddings:
            self.embeddings.close()
        if self.background:
            self.background.close()
        if self.shared_models:
            self.shared_models.close()
        self.budget.close()
        self.containment.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",required=True,type=Path)
    p.add_argument("--config",required=True,type=Path)
    p.add_argument("--cache",required=True,type=Path)
    p.add_argument("--cpu-budget-percent",type=float,default=50)
    p.add_argument("--memory-budget-percent",type=float,default=15)
    p.add_argument("--min-free-memory-percent",type=float,default=15)
    p.add_argument("--adaptive-priority",dest="adaptive_priority",action="store_true",default=True)
    p.add_argument("--no-adaptive-priority",dest="adaptive_priority",action="store_false")
    p.add_argument("--defer-index-on-interactive",dest="defer_index_on_interactive",action="store_true",default=True,
                   help="Pause maintenance index writes while a durable interactive write is in flight (default).")
    p.add_argument("--no-defer-index-on-interactive",dest="defer_index_on_interactive",action="store_false",
                   help="Allow maintenance index writes during interactive writes for comparison.")
    p.add_argument("--rerank-deadline-seconds",type=float,default=.25,
                   help="Maximum foreground reranker wait before falling back to source-checked candidates.")
    args=p.parse_args()
    host=MemoryHost(args.binary,args.config,args.cache,resource_policy={"cpu_percent":args.cpu_budget_percent,"memory_percent":args.memory_budget_percent,"free_percent":args.min_free_memory_percent,"adaptive_priority":args.adaptive_priority,"defer_index_on_interactive":args.defer_index_on_interactive,"rerank_deadline_seconds":args.rerank_deadline_seconds})
    output_lock=threading.Lock()
    state_lock=threading.Lock()
    # Maximum frame size times this bounded count is an 8 MiB input queue ceiling.
    max_pending=128
    capacity=threading.Semaphore(max_pending)
    busy=set()
    def emit(value):
        with output_lock:
            print(json.dumps(value,separators=(",",":")),flush=True)
    def handle(request):
        try:
            try:
                response=host.exchange(request)
            except Exception:
                response={"session":request["session"],"id":request["id"],"error":"host_request_failed","outcome_unknown":True}
            with state_lock:
                busy.discard(request["session"])
            emit(response)
        finally:
            capacity.release()
    try:
        emit({"event":"ready","runtime":"rust-with-local-embedding-host","vector_search":True,
              "embedding_model_loaded":bool(host.embeddings and host.embeddings.model.identity),"indexing_scopes":len(host.index_sessions),
              "resource_budget":host.budget.current(),
              "index_errors":host.index_errors,"max_pending":max_pending,"max_queued_input_bytes":max_pending*65536,"synthetic_only":True,"native_chat_capture":False,
              "resource_limits":host.containment.state()})
        # Keep durable mutations from occupying every foreground slot while
        # they wait behind SQLite's single writer.  A busy write lane must not
        # turn an otherwise fast read/recall into an unbounded host-side wait.
        # Both lanes remain bounded; the write lane is deliberately smaller so
        # it applies natural backpressure before requests reach the broker's
        # writer queue.  Unknown operations are classified as writes by the
        # same conservative predicate used for index deferral.
        inference_limit=host.budget.current()["inference_limit"]
        read_pool_workers,write_pool_workers=foreground_pool_sizes(inference_limit)
        read_pool=concurrent.futures.ThreadPoolExecutor(
            max_workers=read_pool_workers,thread_name_prefix="memory-foreground-read")
        write_pool=concurrent.futures.ThreadPoolExecutor(
            max_workers=write_pool_workers,thread_name_prefix="memory-foreground-write")
        try:
            while True:
                raw=sys.stdin.buffer.readline(65537)
                if not raw:
                    break
                if len(raw)>65536:
                    emit({"error":"invalid_request"})
                    break
                if not raw.endswith(b"\n"):
                    emit({"error":"invalid_request"})
                    break
                try:
                    request=json.loads(raw,object_pairs_hook=unique_object)
                    if not isinstance(request.get("id"),str) or not isinstance(request.get("session"),str):
                        raise ValueError("Invalid request")
                except (ValueError,AttributeError):
                    emit({"error":"invalid_request"})
                    continue
                if not capacity.acquire(blocking=False):
                    emit({"session":request["session"],"id":request["id"],"error":"queue_full","outcome_unknown":False})
                    continue
                with state_lock:
                    duplicate=request["session"] in busy
                    if not duplicate:
                        busy.add(request["session"])
                if duplicate:
                    capacity.release()
                    emit({"session":request["session"],"id":request["id"],"error":"session_busy","outcome_unknown":False})
                    continue
                pool=(write_pool if interactive_request_is_write(request) else read_pool)
                pool.submit(handle,request)
        finally:
            # Wait for accepted requests before closing the broker.  This is
            # equivalent to the previous single executor's context manager,
            # but keeps the two admission lanes independent during the run.
            read_pool.shutdown(wait=True)
            write_pool.shutdown(wait=True)
    finally:
        host.close()


if __name__=="__main__":
    main()
