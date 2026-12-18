# nl-macsec

Linux netlink library for MACsec management for the
[rust-netlink](https://github.com/rust-netlink) project.

This crate manages MACsec secure channels and secure associations through
the `macsec` generic netlink family, as the `ip macsec` command of
[iproute2](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git)
does. The MACsec netdevice itself is created through rtnetlink, for example
with the `rtnetlink` crate.

`NlMacSecHandle::get_all` returns a parsed `NlMacSecState` for each MACsec
SecY. Filter the vector by `NlMacSecState::ifindex` when needed.
`NlMacSecHandle::dump().execute()` yields the same SecYs as a stream, and
`NlMacSecHandle::get().match_ifindex(ifindex).execute()` filters a complete
dump in userspace rather than performing a kernel lookup.

A complete desired state is applied with a single
`NlMacSecHandle::apply(config).execute()` request:

```rust,no_run
use nl_macsec::{
    NlMacSecConfig, NlMacSecSaConfig, NlMacSecSaInstall, NlMacSecSaKey,
    NlMacSecSaKeyId,
};

async fn configure() -> Result<(), Box<dyn std::error::Error>> {
    let (conn, handle, _) = nl_macsec::new_connection()?;
    tokio::spawn(conn);

    let current = handle.get_all().await?;
    println!("{current:?}");

    let mut config = NlMacSecConfig::new(3);
    let mut sa = NlMacSecSaConfig::new(0);
    sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
    sa.install = Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![
        0x81; 16
    ])));
    sa.active = Some(true);
    config.tx_sa = Some(vec![sa]);
    handle.apply(config).execute().await?;
    Ok(())
}
```

`NlMacSecSaConfig::install` is only used when the SA is absent or its key ID
differs from the current state. When the key ID matches, `install` is
ignored, so reapplying the same configuration is a no-op. Change the key ID
when rotating key material. The initial packet number is only used when an
SA is added or replaced; `apply` never changes the PN of an existing SA.

List fields are left untouched when they are `None` and are complete
desired sets when they are `Some`. Set `tx_sa` or `rx_sc` to
`Some(Vec::new())` to remove all of them:

```rust,no_run
use nl_macsec::NlMacSecConfig;

async fn delete() -> Result<(), Box<dyn std::error::Error>> {
    let (conn, handle, _) = nl_macsec::new_connection()?;
    tokio::spawn(conn);

    let mut config = NlMacSecConfig::new(3);
    config.tx_sa = Some(Vec::new());
    config.rx_sc = Some(Vec::new());
    handle.apply(config).execute().await?;
    Ok(())
}
```

An RX SC is kept when it is still listed; set its `sa_list` to
`Some(Vec::new())` to delete all its SAs without deleting the SC.

The offload mode is not part of `NlMacSecConfig` and is not reconciled by
`apply`. Change it separately with
`NlMacSecHandle::set_offload(ifindex, offload).await`; the kernel requires the
interface to be down with no configured TX SAs or RX SCs.

Applying sends requests sequentially and is neither atomic nor
cancellation-safe. If execution stops early, earlier changes remain applied;
re-running the same configuration reconciles the remaining difference.

`NlMacSecApplyRequest::plan()` returns a redacted `NlMacSecPlan` preview.
`execute_with_report()` returns a redacted `NlMacSecApplyReport`; if execution
fails after some requests, the partial report is available through
`NlMacSecError::apply_report()`.

## Examples

Runnable examples are in the `examples` directory (default `tokio_socket`
feature, run as root):

```console
cargo run --example show
cargo run --example configure -- <ifindex> <rx-sci-hex>
cargo run --example multi_sa -- <ifindex> <rx-sci-hex> [off|phy|mac]
cargo run --example purge -- <ifindex>
```

License: MIT
