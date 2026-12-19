//! Synchronous AWS-LC ML-DSA-87 and ML-KEM-1024 for wasm-bindgen.
//! The embedded reactor has its own memory and no filesystem or network.
#![forbid(unsafe_code)]
use js_sys::{
    Function, Object, Reflect, Uint8Array,
    WebAssembly::{Instance, Memory, Module},
};
use std::{cell::OnceCell, rc::Rc};
use wasm_bindgen::{prelude::*, JsCast};
use zeroize::Zeroizing;

struct Reactor {
    exports: Object,
    memory: Memory,
    _entropy: Closure<dyn FnMut(u32, u32) -> u32>,
    _bad_fd: Closure<dyn FnMut() -> u32>,
}

fn function(exports: &Object, name: &str) -> Result<Function, JsValue> {
    Reflect::get(exports, &name.into())?.dyn_into()
}

impl Reactor {
    fn new() -> Result<Self, JsValue> {
        let module = Module::new(&Uint8Array::from(include_bytes!("../pq.wasm").as_slice()))?;
        let memory = Rc::new(OnceCell::<Memory>::new());
        let target = memory.clone();
        let entropy = Closure::wrap(Box::new(move |offset: u32, len: u32| -> u32 {
            let Some(mem) = target.get() else { return 29 };
            let mut bytes = Zeroizing::new(vec![0; len as usize]);
            if getrandom::getrandom(&mut bytes).is_err() {
                return 29;
            }
            Uint8Array::new_with_byte_offset_and_length(&mem.buffer(), offset, len)
                .copy_from(&bytes);
            0
        }) as Box<dyn FnMut(u32, u32) -> u32>);
        let bad_fd = Closure::wrap(Box::new(|| 8u32) as Box<dyn FnMut() -> u32>);
        let wasi = Object::new();
        Reflect::set(&wasi, &"random_get".into(), entropy.as_ref())?;
        for name in ["fd_write", "fd_close", "fd_seek"] {
            Reflect::set(&wasi, &name.into(), bad_fd.as_ref())?;
        }
        let imports = Object::new();
        Reflect::set(&imports, &"wasi_snapshot_preview1".into(), &wasi)?;
        let exports = Instance::new(&module, &imports)?.exports();
        let mem = Reflect::get(&exports, &"memory".into())?.dyn_into::<Memory>()?;
        memory
            .set(mem.clone())
            .map_err(|_| JsValue::from_str("memory initialization"))?;
        function(&exports, "_initialize")?.call0(&JsValue::UNDEFINED)?;
        Ok(Self {
            exports,
            memory: mem,
            _entropy: entropy,
            _bad_fd: bad_fd,
        })
    }

    fn alloc(&self, len: usize) -> Result<Buffer<'_>, JsValue> {
        let size = u32::try_from(len.max(1)).map_err(|_| JsValue::from_str("input too large"))?;
        let ptr = function(&self.exports, "malloc")?
            .call1(&JsValue::UNDEFINED, &size.into())?
            .as_f64()
            .unwrap_or(0.) as u32;
        if ptr == 0 {
            return Err("AWS-LC allocation failed".into());
        }
        Ok(Buffer {
            reactor: self,
            ptr,
            size,
        })
    }

    fn input(&self, data: &[u8]) -> Result<Buffer<'_>, JsValue> {
        let buf = self.alloc(data.len())?;
        if !data.is_empty() {
            buf.view().copy_from(data)
        }
        Ok(buf)
    }

    fn run(&self, name: &str, args: &[u32]) -> Result<(), JsValue> {
        let arguments = js_sys::Array::new();
        for &a in args {
            arguments.push(&a.into());
        }
        let status = function(&self.exports, name)?.apply(&JsValue::UNDEFINED, &arguments)?;
        if status.as_f64() == Some(1.) {
            Ok(())
        } else {
            Err("AWS-LC operation failed".into())
        }
    }
}

struct Buffer<'a> {
    reactor: &'a Reactor,
    ptr: u32,
    size: u32,
}
impl Buffer<'_> {
    fn view(&self) -> Uint8Array {
        Uint8Array::new_with_byte_offset_and_length(
            &self.reactor.memory.buffer(),
            self.ptr,
            self.size,
        )
    }
}
impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        if let Ok(release) = function(&self.reactor.exports, "release") {
            let _ = release.call2(&JsValue::UNDEFINED, &self.ptr.into(), &self.size.into());
        }
    }
}

thread_local! {static ENGINE: Result<Reactor,JsValue> = Reactor::new();}
fn with<R>(op: impl FnOnce(&Reactor) -> Result<R, JsValue>) -> Result<R, JsValue> {
    ENGINE.with(|r| op(r.as_ref().map_err(Clone::clone)?))
}

fn public<const N: usize>(name: &str, seed: &[u8]) -> Result<[u8; N], JsValue> {
    with(|r| {
        let key = r.input(seed)?;
        let out = r.alloc(N)?;
        r.run(name, &[key.ptr, out.ptr])?;
        let mut pk = [0; N];
        out.view().copy_to(&mut pk);
        Ok(pk)
    })
}

pub fn public87(seed: &[u8; 32]) -> Result<[u8; 2592], JsValue> {
    public("public87", seed)
}
pub fn sign87(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 4627], JsValue> {
    with(|r| {
        let key = r.input(seed)?;
        let msg = r.input(message)?;
        let out = r.alloc(4627)?;
        r.run("sign87", &[key.ptr, msg.ptr, message.len() as u32, out.ptr])?;
        let mut sig = [0; 4627];
        out.view().copy_to(&mut sig);
        Ok(sig)
    })
}
pub fn verify87(pk: &[u8], message: &[u8], signature: &[u8]) -> bool {
    pk.len() == 2592
        && signature.len() == 4627
        && with(|r| {
            let key = r.input(pk)?;
            let msg = r.input(message)?;
            let sig = r.input(signature)?;
            r.run(
                "verify87",
                &[key.ptr, msg.ptr, message.len() as u32, sig.ptr],
            )
        })
        .is_ok()
}
pub fn public1024(seed: &[u8; 64]) -> Result<[u8; 1568], JsValue> {
    public("public1024", seed)
}
pub fn encaps1024(pk: &[u8; 1568]) -> Result<(Vec<u8>, Vec<u8>), JsValue> {
    with(|r| {
        let key = r.input(pk)?;
        let ct = r.alloc(1568)?;
        let ss = r.alloc(32)?;
        r.run("encaps1024", &[key.ptr, ct.ptr, ss.ptr])?;
        Ok((ss.view().to_vec(), ct.view().to_vec()))
    })
}
pub fn decaps1024(seed: &[u8; 64], ct: &[u8; 1568]) -> Result<Vec<u8>, JsValue> {
    with(|r| {
        let key = r.input(seed)?;
        let input = r.input(ct)?;
        let ss = r.alloc(32)?;
        r.run("decaps1024", &[key.ptr, input.ptr, ss.ptr])?;
        Ok(ss.view().to_vec())
    })
}
