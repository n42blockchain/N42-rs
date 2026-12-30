//! N42: the answers `use_ethereum_answers` turns on. A test program of its own, as the switch holds
//! for the whole process.

use alloy_provider::Provider;
use reth_chainspec::EthereumHardfork;
use reth_e2e_test_utils::E2ETestSetupExt;
use reth_node_ethereum::EthereumNode;
use reth_rpc_eth_types::simulate::use_ethereum_answers;
use serde_json::{json, Value};

/// The return data of the first call without its leading zeros, or the code of the error.
async fn simulate(provider: &impl Provider, block: Value) -> Result<String, i64> {
    let payload = json!({ "blockStateCalls": [block] });
    match provider.raw_request::<_, Value>("eth_simulateV1".into(), (payload, "latest")).await {
        Ok(blocks) => {
            let call = &blocks[0]["calls"][0];
            assert_eq!(call["status"], "0x1", "{call}");
            let data = call["returnData"].as_str().unwrap();
            Ok(data.trim_start_matches("0x").trim_start_matches('0').to_owned())
        }
        Err(err) => Err(err.as_error_resp().unwrap().code),
    }
}

#[tokio::test]
async fn the_switch_turns_the_execution_api_answers_on() -> eyre::Result<()> {
    let (node, _) = EthereumNode::test_setup_for(EthereumHardfork::Cancun).build_single().await?;
    let provider = node.rpc_provider();
    let (from, to) = (
        "0xc000000000000000000000000000000000000000",
        "0xc200000000000000000000000000000000000000",
    );
    let hash = "0x0100000000000000000000000000000000000000000000000000000000000001";
    // Returns BLOBBASEFEE.
    let state = json!({ to: { "code": "0x4a5f5260205ff3" }, from: { "balance": "0xf4240" } });
    let call = json!([{ "from": from, "to": to }]);
    let cap = |cap: &str| json!([{ "from": from, "to": to, "maxFeePerBlobGas": cap, "blobVersionedHashes": [hash] }]);
    let identity = |account: Value| {
        json!({
            "stateOverrides": { "0x0000000000000000000000000000000000000004": account },
            "calls": [{ "from": from, "to": "0x0000000000000000000000000000000000000004", "input": "0x1234" }],
        })
    };

    for on in [false, true] {
        if on {
            use_ethereum_answers();
        }
        let refused = || if on { Err(-32602) } else { Ok(String::new()) };

        let slots: Result<Value, _> = provider
            .raw_request("eth_getStorageValues".into(), (json!({ to: [] }), "latest"))
            .await;
        assert_eq!(slots.err().map(|err| err.as_error_resp().unwrap().code), on.then_some(-32602));

        let block = json!({ "blockOverrides": { "difficulty": "0x1" }, "calls": call });
        assert_eq!(simulate(&provider, block).await, refused(), "difficulty, on {on}");
        let block = json!({ "blockOverrides": { "bogusField": "0x1" }, "calls": call });
        assert_eq!(simulate(&provider, block).await, refused(), "unknown name, on {on}");
        let known = json!({ "blockNumber": "0x1", "gasLimit": "0x1000000", "blobBaseFee": "0x7" });
        let block = json!({ "blockOverrides": known, "stateOverrides": state, "calls": call });
        assert_eq!(simulate(&provider, block).await, Ok("7".into()), "known names, on {on}");

        // The code answers in place of the precompile; a balance leaves the precompile there.
        let code = simulate(&provider, identity(json!({ "code": "0x602a60005260206000f3" }))).await;
        assert_eq!(code.unwrap(), if on { "2a" } else { "1234" }, "on {on}");
        let balance = simulate(&provider, identity(json!({ "balance": "0x1" }))).await;
        assert_eq!(balance.unwrap(), "1234", "on {on}");

        // The block has its blob base fee of 1, and a zero cap still pays none.
        let block = json!({ "stateOverrides": state, "calls": call });
        let fee = simulate(&provider, block).await.unwrap();
        assert_eq!(fee, if on { "1" } else { "" }, "on {on}");
        let block = json!({ "stateOverrides": state, "calls": cap("0x0") });
        assert_eq!(simulate(&provider, block).await, Ok(String::new()), "on {on}");
        let block = json!({ "stateOverrides": state, "calls": cap("0x2") });
        let fee = simulate(&provider, block).await.unwrap();
        assert_eq!(fee, if on { "1" } else { "" }, "on {on}");
    }
    Ok(())
}
