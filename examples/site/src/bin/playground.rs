//! Writes what the home page's `copy` gives into a fresh `doxa new hello`, so CI can compile it:
//! `playground <dir> [command…]`, where each command runs in the page's terminal first.

use std::path::Path;

use site::play::Play;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: playground <dir> [command…]");
    let mut play = Play::new();
    for command in args {
        play.run(&command);
        assert!(play.broken.is_none(), "{command}: {:?}", play.broken);
    }
    for (name, text) in play.copy() {
        let path = Path::new(&dir).join(name);
        std::fs::create_dir_all(path.parent().expect("a file in the app"))?;
        std::fs::write(path, text)?;
    }
    Ok(())
}
