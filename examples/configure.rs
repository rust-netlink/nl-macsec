// SPDX-License-Identifier: MIT

use std::error::Error;

use nl_macsec::{
    MacsecConfig, MacsecKey, MacsecKeyId, MacsecRxScConfig, MacsecSaConfig,
    MacsecSaInstall, new_connection,
};

fn sa(an: u8, key: u8) -> MacsecSaConfig {
    let mut sa = MacsecSaConfig::new(an);
    sa.key_id = Some(MacsecKeyId::new([key; 16]));
    sa.install =
        Some(MacsecSaInstall::new(MacsecKey::new(vec![key; 16])).initial_pn(1));
    sa.active = Some(true);
    sa
}

async fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let ifindex: u32 = args
        .next()
        .expect("usage: configure <ifindex> <rx-sci-hex>")
        .parse()?;
    let sci = u64::from_str_radix(
        args.next()
            .expect("usage: configure <ifindex> <rx-sci-hex>")
            .trim_start_matches("0x"),
        16,
    )?;

    let (conn, handle, _) = new_connection()?;
    tokio::spawn(conn);

    let mut config = MacsecConfig::new(ifindex);
    config.tx_sa = Some(vec![sa(0, 0x81)]);

    let mut rx_sc = MacsecRxScConfig::new(sci);
    rx_sc.active = Some(true);
    rx_sc.sa_list = Some(vec![sa(0, 0x82)]);
    config.rx_sc = Some(vec![rx_sc]);

    handle.apply(&config).await?;
    println!(
        "applied TX SA 0 and RX SC {sci:016x} with RX SA 0 on ifindex \
         {ifindex}"
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run())
}
