"""Select one compiler frontend for an immutable W0 input and W2 result."""
from dataclasses import dataclass
import json
from time import perf_counter_ns

from w1.frontend import Result
from w1.wire import Failure, Where, cj1
from .capture import assemble, capture, select
from .engine import CAPACITY, MAX_NODES, Image, sha
from .reference import reference


@dataclass(frozen=True, slots=True)
class NativeResult(Result):
    _references: bytes

    def frontend_inspect(self):
        return {**self.model(),"typeReferences":json.loads(self._references),"diagnostics":[]}


def native(selected, stats, on_structural=None):
    with Image() as image:
        try:
            cap, first = capture(image, selected)
            stats["selectedSourceHash"] = sha(first.raw)
            initial_generation = cap.generation
            doc = first
            pending, documents, scheduled = [], [], set()
            size = count = 0
            while True:
                locks = image.inspect_package(doc,revision=cap.revision,root=cap.root,project=cap.project)
                scheduled.add(doc.revision)
                documents.append(doc)
                size += len(doc.raw)
                count += doc.count
                if size > CAPACITY or count > MAX_NODES or len(documents)>128:
                    raise Failure("ResourceLimitExceeded","pin",Where(first.revision),"W8.5 closure arena")
                for dep in reversed(locks):
                    if dep not in scheduled:
                        if len(scheduled)>=128:
                            raise Failure("ResourceLimitExceeded","pin",Where(first.revision),"locked packages")
                        scheduled.add(dep)
                        pending.append(dep)
                if not pending:
                    break
                # The native lock reader selects the next content address. Take one tape at a time.
                cap, doc = assemble(image,selected.get,pending.pop(),None,0,None)
            result = (image.bind(documents,initial_generation,on_structural=on_structural)
                      if on_structural is not None else image.bind(documents,initial_generation))
            refs = [r for doc in documents for r in doc.type_references]
            stats["typeReferences"] = len(refs)
            return NativeResult(result.revision,result.root,result.generation,result.project,
                                result.export_result(),cj1.wire(refs))
        finally:
            stats.update(image.metrics)


def observe(fn):
    try:
        result = fn()
    except Failure as failure:
        return None, failure, {"status":"Rejected","diagnostic":failure.item}
    return result, None, {"status":"Accepted","w2SHA256":sha(result.export_result())}


def load(path, *, mode="bootstrap", revision=None, store=None, project=None, stats=None, after_pin=None,
         on_structural=None):
    if mode not in ("bootstrap","native","compare"):
        raise ValueError("unsupported frontend mode")
    stats = {} if stats is None else stats
    started = perf_counter_ns()
    try:
        with select(path,project=project,revision=revision,store=store,after_pin=after_pin) as selected:
            if mode == "bootstrap":
                return reference(selected,stats)
            if mode == "native":
                return native(selected, stats,on_structural)
            primary, error, baseline = observe(lambda: reference(selected,stats))
            native_stats = {}
            try:
                other, fault, candidate = observe(lambda: native(selected,native_stats))
            except (OSError, RuntimeError) as unavailable:
                other, fault = None, None
                candidate = {"status":"Unknown","code":getattr(unavailable,"code",type(unavailable).__name__),
                             "detail":str(unavailable)}
            stats.update({k:v for k,v in native_stats.items() if k != "selectedSourceHash"})
            if primary is not None and other is not None:
                match = primary.export_result() == other.export_result()
            elif error is not None and fault is not None:
                keys = ("code","revision","module","definition","node","field")
                match = all(error.item[k] == fault.item[k] for k in keys)
            else:
                match = False
            stats["comparison"] = {"match":match,"bootstrap":baseline,"native":candidate}
            if error:
                raise error
            return primary
    finally:
        stats["loadNs"] = perf_counter_ns()-started
