use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use serde_json::json;
use std::path::Path;

#[path = "../../core/examples/support/mod.rs"]
mod support;
mod measurements;

pub use measurements::run_benchmark;

#[no_mangle]
pub extern "system" fn Java_org_safemeet_benchmark_MainActivity_runNativeBench(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    iterations: jint,
    output_dir: JString<'_>,
) -> jstring {
    let result = (|| -> anyhow::Result<String> {
        let dir: String = env.get_string(&output_dir)?.into();
        let n = (iterations as usize).clamp(30, 3000);
        measurements::run_benchmark(n, Path::new(&dir))
    })();
    let payload = match result {
        Ok(report) => report,
        Err(err) => json!({"status":"error", "message": format!("{err:#}")}).to_string(),
    };
    match env.new_string(payload) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
