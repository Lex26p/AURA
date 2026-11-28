"""Static provenance, device ownership and checked platform ABI emission."""
from dataclasses import dataclass, replace
from system_contracts import reject
from system_frontend import ACCESS, SPACES, WIDTH


@dataclass
class Resource:
    kind: str
    origin: str = ""
    length: object = None
    alignment: int = 1
    space: str = "process"
    offset: object = 0
    element: str = "U8"
    mode: str = "mut"
    live: bool = True
    ticket: str = ""
    mapped: bool = False
    masked: bool = True
    width: int = 1


class SystemOperations:
    def resource(self,s,key,kinds,d):
        r=s.system.get(key)
        if not r or r.kind not in kinds:
            reject("PointerProvenance" if "address" in kinds or "ptr" in kinds else "SystemResourceMismatch",
                   dict(d,resource=key),"operand lacks an authenticated reference of the required kind")
        if not r.live or (r.origin in s.system and not s.system[r.origin].live):
            reject("StalePointer" if r.kind in ("ptr","address","region") else "StaleResource",
                   dict(d,resource=key,origin=r.origin),"origin was released or moved")
        return r

    def word(self,s,v,d,typ=None):
        if type(v) is int:
            known=v
        else:
            actual,known=self.scalar(s,v,d)
            if actual not in ("U8","U32") or (typ and actual!=typ):
                reject("PointerTypeMismatch",dict(d,resource=v),"scalar operand has an incompatible width")
        if typ=="U8" and known is not None and known>255:
            reject("PointerTypeMismatch",d,"value does not fit U8")
        return known

    def pointer(self,s,k,d,*,width=None,align=1,size=None,mut=False):
        r=self.resource(s,k,("ptr",),d)
        if not r.origin:
            reject("NullDereference",dict(d,resource=k),"null has no storage")
        if r.space not in ("process","external"):
            reject("AddressSpaceMismatch",dict(d,resource=k),"ordinary memory access requires a process-visible origin")
        if width and WIDTH[r.element]!=width:
            reject("PointerTypeMismatch",dict(d,resource=k),"pointer element disagrees with access width")
        if mut and r.mode!="mut":
            reject("PointerPermission",dict(d,resource=k),"write requires an exclusive mutable pointer contract")
        self.extent(r,r.offset,size,align,dict(d,resource=k))
        return r

    @staticmethod
    def extent(r,at,size,align,d):
        if at is not None:
            if at<0 or (r.length is not None and at>r.length):
                reject("PointerBounds",d,"address falls outside the originating span")
            if r.alignment>=align and at%align:
                reject("PointerAlignment",d,"offset violates the required alignment")
            if size is not None and r.length is not None and size>r.length-at:
                reject("PointerBounds",d,"access extends beyond the originating span")

    @staticmethod
    def native(op,code,args,typ="U32",check=True,**meta):
        op.update(op="sys.native",code=code,args=args,type=typ,check=check,**meta)

    def memory_operation(self,op,s,d):
        tag,k,src=op["op"],op["id"],op.get("source")
        elem=op.get("element")
        w=WIDTH.get(elem)
        mode=op.get("mode")
        d=dict(d,resource=src or k)
        if tag in ("mem.local","mem.external"):
            n,alignment=op["bytes"],op["alignment"]
            if not 1<=n<=256 or alignment not in (1,2,4) or (w and (w>n or w>alignment)):
                reject("PointerAlignment",d,"the bounded stack extent or initializer alignment is not supported")
            space="external" if tag=="mem.external" else "process"
            s.system[k]=Resource("region",length=n,alignment=alignment,space=space)
            op.update(op="sys.local",space=space)
            if "initial" in op:
                self.word(s,op["initial"],d,elem)
                op["value"]=op["initial"]
            return
        if tag in ("mem.free","mem.move"):
            r=self.resource(s,src,("region",),d)
            if r.mapped:
                reject("WrongProvider",d,"Linux mappings must be released by munmap")
            if tag=="mem.move":
                s.system[k]=replace(r)
            r.live=False
            self.native(op,3 if tag=="mem.free" else 4,[src])
            return
        if tag=="ptr.null":
            s.system[k]=Resource("ptr",element=elem,mode=mode)
            self.native(op,12,[])
            return
        if tag=="ptr.isNull":
            self.resource(s,src,("ptr",),d)
            op.update(op="sys.isNull",type="U8")
            s.values[k]=("U8",None)
            return
        if tag in ("ptr.of","ptr.from"):
            r=self.resource(s,src,("region",),d)
            if mode=="mut" and r.mode!="mut":
                reject("PointerPermission",d,"origin grants read-only access")
            base=Resource("ptr",src,r.length,r.alignment,r.space,element=elem,mode=mode)
            if tag=="ptr.of":
                base.offset=self.word(s,op["offset"],d,"U32")
                args=[src,op["offset"],w,int(mode=="mut")]
                code=5
            else:
                proof=self.resource(s,op["address"],("address",),d)
                if proof.origin!=src:
                    reject("PointerProvenance",d,"address token belongs to a different resource identity")
                if mode=="mut" and proof.mode!="mut":
                    reject("PointerPermission",d,"address conversion may only retain or narrow authority")
                base.offset,base.space=proof.offset,proof.space
                args=[src,op["address"],w,int(mode=="mut")]
                code=11
            self.extent(base,base.offset,0,w,d)
            s.system[k]=base
            self.native(op,code,args)
            return
        if tag.startswith("addr."):
            r=self.resource(s,src,("address",),d)
            if tag=="addr.space":
                target=op["space"]
                if target!=r.space and (r.space,target)!=("external","process"):
                    reject("AddressSpaceMismatch",d,"no authority bridges these address spaces")
                s.system[k]=replace(r,space=target)
                self.native(op,44,[src,1+SPACES.index(target)])
            else:
                s.values[k]=("U32",None)
                self.native(op,42 if tag=="addr.low" else 43,[src])
            return
        r=self.pointer(s,src,d,width=w if tag in ("ptr.load","ptr.store") else None,
                       align=w or 1,size=w if tag in ("ptr.load","ptr.store") else 0,mut=tag=="ptr.store")
        if tag=="ptr.address":
            s.system[k]=replace(r,kind="address")
            self.native(op,10,[src])
        elif tag=="ptr.cast":
            if mode=="mut" and r.mode!="mut":
                reject("PointerPermission",d,"cast cannot introduce write authority")
            s.system[k]=replace(r,element=elem,mode=mode)
            self.native(op,7,[src,w,int(mode=="mut")])
        elif tag=="ptr.add":
            n=self.word(s,op["count"],d,"U32")
            offset=None
            if n is not None and r.offset is not None:
                offset=r.offset+(-1 if op["subtract"] else 1)*WIDTH[r.element]*n
            self.extent(r,offset,0,WIDTH[r.element],d)
            s.system[k]=replace(r,offset=offset)
            self.native(op,6,[src,op["count"],int(op["subtract"])])
        elif tag=="ptr.store":
            self.word(s,op["value"],d,elem)
            self.native(op,9,[src,w,op["value"]])
        else:
            s.values[k]=(elem,None)
            self.native(op,8,[src,w],elem)

    def device_operation(self,op,s,d):
        tag,k,src=op["op"],op["id"],op.get("source")
        d=dict(d,resource=src or k)
        if tag=="driver.claim":
            if any(r.kind=="driver" and r.live and r.offset==op["key"] for r in s.system.values()):
                reject("DriverBusy",d,"a driver already owns this test-device identity")
            s.system[k]=Resource("driver",offset=op["key"])
            self.native(op,21,[op["key"]])
            return
        if tag=="mmio.fence":
            self.native(op,39,[])
            return
        if tag=="driver.release":
            self.resource(s,src,("driver",),d)
            if any(r.origin==src and r.live for r in s.system.values()):
                reject("LiveDeviceResource",d,"release ranges, DMA buffers and handlers first")
            s.system[src].live=False
            self.native(op,22,[src])
            return
        if tag in ("mmio.open","irq.bind","dma.new"):
            self.resource(s,src,("driver",),d)
            if tag=="irq.bind":
                fn=op["function"]
                if fn not in self.p.contracts.handlers:
                    reject("InterruptAbiMismatch",dict(d,handler=fn),"endpoint requires a declared interrupt handler")
                self.p.access(fn,self.qid.split(".")[0])
                if fn.split(".")[0]!=self.qid.split(".")[0] and not self.p.functions[fn]["public"]:
                    reject("InaccessibleDefinition",d,"handler must be visible to its registering module")
                s.system[k]=Resource("irq",src)
                code,args=35,[src,self.p.contracts.handlers[fn]]
            elif tag=="mmio.open":
                n,w,a=op["bytes"],op["width"],op["access"]
                if w not in (1,2,4) or not n or n%w:
                    reject("MmioWidthMismatch",d,"mapped extent must contain whole registers of the declared width")
                s.system[k]=Resource("mmio",src,n,alignment=w,mode=a,width=w)
                code,args=23,[src,n,w,1+ACCESS.index(a)]
            else:
                n,align=op["bytes"],op["alignment"]
                if not n or not align or (align & (align-1)) or align>4096:
                    reject("DmaAlignment",d,"DMA provider requires a power-of-two alignment up to one page")
                s.system[k]=Resource("dma",src,n,alignment=align)
                code,args=28,[src,n,align]
            self.native(op,code,args)
            return
        prefix=tag.partition(".")[0]
        r=self.resource(s,src,(prefix,),d)
        if tag=="dma.start":
            if r.ticket:
                reject("DmaOwnedByDevice",d,"device already owns this buffer")
            r.ticket=k
            s.system[k]=Resource("ticket",src)
            self.native(op,29,[src])
        elif tag=="dma.ack":
            key=op["ticket"]
            if not r.ticket or r.ticket!=key:
                reject("InvalidDmaTicket",d,"completion must consume this transfer's live generation")
            self.resource(s,key,("ticket",),d)
            r.ticket=""
            s.system[key].live=False
            self.native(op,30,[src,key])
        elif tag=="dma.address":
            s.system[k]=Resource("address",src,r.length,space="device",mode="read")
            self.native(op,34,[src])
        elif r.ticket:
            reject("DmaOwnedByDevice",d,"CPU access and release require acknowledged device completion")
        elif tag in ("mmio.close","dma.free","irq.end"):
            r.live=False
            self.native(op,{"mmio.close":26,"dma.free":33,"irq.end":38}[tag],[src])
        elif tag=="mmio.count":
            s.values[k]=("U32",None)
            self.native(op,27,[src])
        elif tag=="irq.mask":
            r.masked=op["masked"]
            self.native(op,36,[src,int(r.masked)])
        elif tag=="irq.deliver":
            if r.masked:
                reject("InterruptMasked",d,"unmask the endpoint before event delivery")
            self.word(s,op["value"],d,"U32")
            s.values[k]=("U32",None)
            self.native(op,37,[src,op["value"]])
        else:
            io=prefix=="mmio"
            w=op["width"]
            store=tag.endswith(".write")
            if w not in (1,2,4) or (io and w!=r.width):
                reject("MmioWidthMismatch" if io else "DmaWidthMismatch",d,"access width disagrees with the device contract")
            offset=self.word(s,op["offset"],d,"U32")
            if offset is not None and offset%w:
                reject("MmioAlignment" if io else "DmaAlignment",d,"register/buffer offset violates access alignment")
            self.extent(r,offset,w,w,d)
            if io and ((store and r.mode=="ro") or (not store and r.mode=="wo")):
                reject("DevicePermission",d,"operation is excluded by this register access contract")
            args=[src,op["offset"],w]
            if store:
                v=self.word(s,op["value"],d)
                if v is not None and v>=1<<(8*w):
                    reject("DeviceWidthOverflow",d,"value does not fit the register width")
                args.append(op["value"])
            else:
                s.values[k]=("U32",None)
            self.native(op,(25 if store else 24) if io else (32 if store else 31),args)
