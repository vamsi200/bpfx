use bpfx::{Bpfx, process::ProcessFilter};
use futures::StreamExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(ProcessFilter::ALL)?;

    let _runtime = bpfx.run();

    println!("Watching process activity (Ctrl+C to exit)...");

    while let Some(event) = events.next().await {
        println!("{event}");
    }

    Ok(())
}
