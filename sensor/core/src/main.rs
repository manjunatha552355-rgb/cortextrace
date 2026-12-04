//! Sensor service entry point. NOT COMPILED OR RUN on the authoring machine.
//! Loads the pinned keys from the install directory (root-owned), starts the OS backend and serves the channel.
//! Nothing is collected until a PrivilegedActivation is accepted (channel.rs).

fn main() {
    // Per-OS entry points live in the backend crates (windows/, linux/) and the macOS extension; each constructs its
    // Backend and calls `cortextrace_sensor_core::channel::Session::run` per accepted, peer-checked connection.
    eprintln!("cortextrace-sensor: run the OS-specific service binary (cortextrace-sensor-windows / -linux) or the macOS system extension");
    std::process::exit(2);
}
