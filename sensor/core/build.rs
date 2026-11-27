// Generates the message types from the frozen wire contract (proto/cortextrace/sensor/v1/sensor.proto). Not compiled here.
fn main() {
    let root = "../../proto";
    prost_build::compile_protos(
        &[format!("{root}/cortextrace/sensor/v1/sensor.proto")],
        &[root.to_string()],
    )
    .expect("compile sensor.proto");
    println!("cargo:rerun-if-changed={root}/cortextrace/sensor/v1/sensor.proto");
}
