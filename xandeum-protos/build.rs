use prost_build::Config;

fn main() {
    let mut config = Config::new();

    config.type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]");

    config.extern_path(".serde", "::serde");

    config
        .compile_protos(
            &["xandeum-protos/response.proto", "xandeum-protos/types.proto"], 
            &["xandeum-protos"],
        )
        .expect("Failed to compile Protobuf files");
}
