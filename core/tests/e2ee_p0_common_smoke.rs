#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

#[test]
fn common_world_setup_compiles_and_bootstraps() -> Result<()> {
    let _world = AliceBobWorld::setup()?;
    Ok(())
}
