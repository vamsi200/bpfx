use bpfx::{Bpfx, FileEvent, FileMask, file::FileFilter};
use futures::StreamExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let mut bpfx = Bpfx::new()?;

    let filter = FileFilter {
        event_type: FileMask::ALL,
        ..Default::default()
    };

    let mut events = bpfx.subscribe(filter)?;

    let _ = bpfx.run();

    println!("Watching file events (Ctrl+C to exit)...");

    while let Some(event) = events.next().await {
        if event.failed() {
            println!("failed..");
            continue;
        }

        match event {
            FileEvent::Create(e) => {
                println!("{e}");
            }
            FileEvent::Open(e) => {
                println!("{e}");
            }

            FileEvent::Rename(e) => {
                println!("{e}");
            }
            FileEvent::Read(e) => {
                println!("{e}")
            }
            FileEvent::Close(e) => {
                println!("{e}")
            }
            FileEvent::Delete(e) => {
                println!("{e}")
            }

            FileEvent::Mkdir(e) => {
                println!("{e}");
            }

            FileEvent::FileLink(e) => {
                println!("{e}");
            }

            FileEvent::FileSymLink(e) => {
                println!("{e}");
            }
            _ => {}
        }
    }

    Ok(())
}
