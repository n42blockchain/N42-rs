//! Follows the beacon chain of an Ethereum network with Lighthouse's beacon node as a library. The
//! consensus rules are Lighthouse's; this program only starts them on a network directory, wired to
//! an execution client by the Engine API. It takes the flags of `lighthouse beacon_node`.

use beacon_node::ProductionBeaconNode;
use clap::{Arg, ArgAction, ArgMatches};
use environment::EnvironmentBuilder;
use task_executor::ShutdownReason;
use tracing_subscriber::EnvFilter;
use types::{EthSpec, EthSpecId};

fn main() -> Result<(), String> {
    let dir = |name: &'static str, help| {
        Arg::new(name)
            .long(name)
            .value_name("DIR")
            .required(true)
            .help(help)
    };
    let matches = beacon_node::cli_app()
        .name(env!("CARGO_PKG_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .arg(dir(
            "datadir",
            "Where the databases and the network identity are kept",
        ))
        .arg(dir(
            "testnet-dir",
            "The network: config.yaml, deposit_contract_block.txt, genesis.ssz",
        ))
        .arg(
            Arg::new("genesis-state-url")
                .long("genesis-state-url")
                .value_name("URL")
                .help("A beacon API to take the genesis state from"),
        )
        .arg(
            Arg::new("genesis-state-url-timeout")
                .long("genesis-state-url-timeout")
                .value_name("SECONDS")
                .default_value("300")
                .help("The time that may take"),
        )
        // Read by Lighthouse's configuration, but defined in its own program.
        .args(["disable-malloc-tuning", "stdin-inputs"].map(|name| {
            Arg::new(name)
                .long(name)
                .action(ArgAction::SetTrue)
                .hide(true)
        }))
        .get_matches();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let network = clap_utils::parse_testnet_dir(&matches, "testnet-dir")?.ok_or("no network")?;
    match network.eth_spec_id()? {
        EthSpecId::Mainnet => run(
            EnvironmentBuilder::mainnet().eth2_network_config(network)?,
            &matches,
        ),
        EthSpecId::Minimal => run(
            EnvironmentBuilder::minimal().eth2_network_config(network)?,
            &matches,
        ),
        id => Err(format!("the preset {id} isn't supported")),
    }
}

/// Runs the beacon node until a signal or a failure ends it.
fn run<E: EthSpec>(builder: EnvironmentBuilder<E>, matches: &ArgMatches) -> Result<(), String> {
    let mut environment = builder.multi_threaded_tokio_runtime()?.build()?;
    let context = environment.core_context();
    let config = beacon_node::get_config(matches, &context)?;
    let node = environment
        .runtime()
        .block_on(ProductionBeaconNode::new(context, config))?;
    let reason = environment.block_until_shutdown_requested()?;
    tracing::info!(?reason, "Shutting down");
    environment.fire_signal();
    drop(node);
    environment.shutdown_on_idle();
    match reason {
        ShutdownReason::Success(_) => Ok(()),
        ShutdownReason::Failure(why) => Err(why.into()),
    }
}
