//! Who answers on the device, and where its key stands.
//!
//!     key (--speculos <host:port> | --hidraw [<node>])
//!
//! Three commands, each of which only reads: nothing is asked on the
//! device's screen, nothing is written on it, and nothing is signed.

use std::{env, process};

use xmss_signer_host::{Device, LastLeaf, Record, Speculos, Transport, APP_NAME};

fn usage() -> ! {
    eprintln!("usage: key (--speculos <host:port> | --hidraw [<node>])");
    process::exit(2)
}

fn fail(what: impl AsRef<str>) -> ! {
    println!("{}", what.as_ref());
    process::exit(1)
}

fn transport(kind: &str, target: Option<&str>) -> Box<dyn Transport> {
    match kind {
        "--speculos" => {
            let address = target.unwrap_or_else(|| usage());
            match Speculos::connect(address) {
                Ok(speculos) => Box::new(speculos),
                Err(error) => fail(format!("no emulator at {address}: {error}")),
            }
        }
        #[cfg(target_os = "linux")]
        "--hidraw" => {
            use xmss_signer_host::Hidraw;
            let node = match target {
                Some(node) => node.into(),
                None => Hidraw::find().unwrap_or_else(|error| fail(format!("{error}"))),
            };
            println!("device at {}", node.display());
            match Hidraw::open(&node) {
                Ok(hidraw) => Box::new(hidraw),
                Err(error) => fail(format!("{}: {error}", node.display())),
            }
        }
        _ => usage(),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(kind) = args.first() else { usage() };
    // The rehearsal's script adds its own options after the link: they are
    // not for this example.
    let target = args.get(1).filter(|word| !word.starts_with("--"));
    let mut device = Device::new(transport(kind, target.map(String::as_str)));

    let name = device
        .app_name()
        .unwrap_or_else(|error| fail(format!("who answers: {error}")));
    println!("{name:?} answers");
    if name != APP_NAME {
        fail(format!("open {APP_NAME:?} on the device"));
    }
    match device.version() {
        Ok((major, minor, patch)) => println!("app version {major}.{minor}.{patch}"),
        Err(error) => fail(format!("the version: {error}")),
    }
    let key = match device.key() {
        Ok(Some(key)) => key,
        Ok(None) => {
            println!("the device holds no key");
            return;
        }
        Err(error) => fail(format!("the key: {error}")),
    };
    let hex: String = key
        .public_key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("scheme       {}", key.scheme);
    println!("account      {}, tree {}", key.account, key.tree);
    println!("public key   {hex}");
    match key.record {
        Record::NoFirstLeaf => {
            println!("first leaf   not set: the key signs nothing before it is");
        }
        Record::Lost => println!("record       damaged: the first leaf has to be set again"),
        Record::Set => {
            let leaves = key.scheme.leaves();
            println!(
                "next leaf    {} of {leaves}: {} left",
                key.next_leaf,
                leaves.saturating_sub(key.next_leaf)
            );
            let below = match key.last {
                LastLeaf::Idle => "nothing is reserved",
                LastLeaf::Reserved => "the leaf below is reserved for a request, not signed yet",
                LastLeaf::Signed => {
                    "the leaf below is signed: its request, asked again, gets it back"
                }
            };
            println!("             {below}");
        }
    }
}
