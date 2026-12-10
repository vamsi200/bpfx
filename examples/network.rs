use bpfx::{Bpfx, NetworkMask, network::NetworkFilter};
use futures::StreamExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let mut bpfx = Bpfx::new()?;

    let filter = NetworkFilter {
        event_mask: NetworkMask::ALL,
        ..Default::default()
    };

    let mut events = bpfx.subscribe(filter)?;

    let _runtime = bpfx.run();

    println!("Watching network activity (Ctrl+C to exit)...");

    while let Some(event) = events.next().await {
        println!("{event}");
    }

    Ok(())
}
