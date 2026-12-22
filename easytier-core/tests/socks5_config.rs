use easytier_core::config::toml::TomlConfig;
#[cfg(feature = "management")]
use easytier_core::{
    config::{
        api::network_config_from_toml,
        api_input::{NetworkConfig, NetworkConfigExt},
        gateway::GatewayRuntimeConfig,
        toml::ConfigLoader,
    },
    instance::CoreInstanceConfig,
};
#[cfg(feature = "management")]
use prost::Message;

const PROXY: &str = "socks5://alice:p%40ss%3Aword@127.0.0.1:10001";

#[cfg(feature = "management")]
fn gateway(config: &TomlConfig) -> GatewayRuntimeConfig {
    CoreInstanceConfig::from_toml(config)
        .unwrap()
        .connectivity
        .runtime
        .gateway
}

#[test]
fn malformed_socks5_toml_does_not_echo_credentials() {
    for line in [
        format!("socks5_proxy = \"{PROXY}"),
        format!("'socks5_proxy' = '{PROXY}' trailing"),
        format!("socks5_proxy = \"\"\"\n{PROXY}"),
    ] {
        let input = format!("hostname = 'node'\n{line}");
        let error = TomlConfig::new_from_str_with_source("proxy.toml", &input).unwrap_err();
        assert!(error.to_string().contains("proxy.toml"));
        for diagnostic in [
            error.to_string(),
            format!("{error:#}"),
            format!("{error:?}"),
        ] {
            assert!(!diagnostic.contains("alice"));
            assert!(!diagnostic.contains("p%40ss%3Aword"));
        }
    }
}

#[cfg(feature = "management")]
#[test]
fn socks5_structured_edits_preserve_runtime_bind_and_authentication() {
    let original = TomlConfig::new_from_str(&format!("socks5_proxy = '{PROXY}'")).unwrap();
    let expected = gateway(&original);
    assert!(expected.socks5_auth.is_some());
    let loopback = "127.0.0.1:10001".parse().unwrap();
    assert_eq!(expected.socks5_bind, Some(loopback));

    // RPC 走 Protobuf, 表单走 JSON. 两种入口都应保留 URL, 即使用户只改了主机名.
    let rpc = network_config_from_toml(&original);
    let form = NetworkConfig::new_from_config(&original).unwrap();
    for mut config in [
        NetworkConfig::decode(rpc.encode_to_vec().as_slice()).unwrap(),
        serde_json::from_value(serde_json::to_value(form).unwrap()).unwrap(),
    ] {
        assert_eq!(config.socks5_proxy.as_deref(), Some(PROXY));
        assert_eq!(config.socks5_port, Some(10001));
        assert!(!format!("{config:?}").contains("p%40ss"));
        config.hostname = Some("edited".into());
        let saved = TomlConfig::new_from_str(&config.gen_config().unwrap().dump()).unwrap();
        assert_eq!(saved.get_hostname(), "edited");
        assert_eq!(gateway(&saved), expected);

        config.socks5_port = Some(10002);
        let edited = gateway(&config.gen_config().unwrap());
        let mut changed = loopback;
        changed.set_port(10002);
        assert_eq!(edited.socks5_bind, Some(changed));
        assert_eq!(edited.socks5_auth, expected.socks5_auth);
        config.enable_socks5 = Some(false);
        assert!(config.gen_config().unwrap().get_socks5_portal().is_none());
    }
}

#[cfg(feature = "management")]
#[test]
fn socks5_invalid_url_never_falls_back_to_anonymous_port() {
    let mut config = network_config_from_toml(&TomlConfig::default());
    config.enable_socks5 = Some(true);
    config.socks5_port = Some(1080);
    let legacy = gateway(&config.gen_config().unwrap());
    let wildcard = "0.0.0.0:1080".parse().unwrap();
    assert_eq!(legacy.socks5_bind, Some(wildcard));
    assert!(legacy.socks5_auth.is_none());

    for invalid in ["", "a@127.0.0.1:80", ":@127.0.0.1:80", "bad:80"] {
        config.socks5_proxy = Some(invalid.into());
        assert!(config.gen_config().is_err());
    }
    config.socks5_proxy = Some(PROXY.into());
    config.socks5_port = Some(65536);
    assert!(config.gen_config().is_err());
    config.socks5_port = None;
    assert!(gateway(&config.gen_config().unwrap()).socks5_auth.is_some());
}
