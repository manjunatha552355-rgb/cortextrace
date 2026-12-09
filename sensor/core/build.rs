// Generates the message types from the frozen wire contract (proto/cortextrace/sensor/v1/sensor.proto).
// protox is a pure-Rust protobuf compiler, so no external `protoc` binary is needed to build.
fn main() {
    let root = "../../proto";
    let fds = protox::compile(["cortextrace/sensor/v1/sensor.proto"], [root]).expect("compile sensor.proto");
    prost_build::compile_fds(fds).expect("generate sensor.proto types");
    println!("cargo:rerun-if-changed={root}");
}
