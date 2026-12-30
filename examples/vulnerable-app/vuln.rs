// DO NOT DEPLOY — Intentionally vulnerable Rust test fixture
use std::process::Command;

pub fn run(ptr: *const u8, cmd: &str, val: Option<i32>) -> i32 {
    unsafe { let _ = *ptr; }
    let _ = Command::new("bash").arg("-c").arg(cmd);
    let _x: u64 = unsafe { std::mem::transmute(1i64) };
    val.unwrap()
}
