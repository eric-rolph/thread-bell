//! JNI entry point for Android Kotlin (`io.github.ericrolph.threadbell.Core`).

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass};

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_ericrolph_threadbell_Core_process<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JByteArray<'local>,
) -> JByteArray<'local> {
    let bytes = match env.convert_byte_array(input) {
        Ok(b) => b,
        Err(_) => return JByteArray::default(),
    };
    let text = String::from_utf8_lossy(&bytes);
    match std::panic::catch_unwind(|| super::process(&text)) {
        Ok(Ok(out)) => env
            .byte_array_from_slice(out.as_bytes())
            .unwrap_or_default(),
        _ => JByteArray::default(),
    }
}
