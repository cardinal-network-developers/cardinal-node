//! `cardinal2 import`: pages into an application's space, with the help of
//! any AI the person likes (`basics/import.md`, D373). Cardinal asks none
//! itself. It gives a text to copy, and reads, checks and shows what comes
//! back before any of it is kept.

use crate::{printable, prompt};
use anyhow::{anyhow, bail, Context};
use cardinald::Paths;
use clap::Subcommand;
use import::{Answer, Form, Laid, Pages};
use opens::folder::Folder;
use opens::{App, Bring, Way};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Subcommand)]
pub enum ImportCmd {
    /// The text to give an AI, together with your PDF or photos.
    Text {
        /// What it is for, such as `Patterns` or `Recipes`.
        app: String,
        /// What the AI should know, such as the size you make: "size M".
        #[arg(long, value_name = "WORDS")]
        say: Option<String>,
    },
    /// Get a folder of PDFs and photos ready for an agent to read, all at once.
    Folder {
        /// The folder. What is in it stays as it is.
        dir: PathBuf,
        /// What to look for, such as `Patterns` or `Recipes`. Left out, both.
        #[arg(long = "for", value_name = "APP")]
        app: Vec<String>,
        /// What the agent should know, such as the size you make: "size M".
        #[arg(long, value_name = "WORDS")]
        say: Option<String>,
    },
    /// For the agent: check the last step, and say what to do next.
    Next {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Look at what the AI answered, or at a whole folder, and keep nothing.
    Check(Given),
    /// Look at what the AI answered, and keep it in one of your spaces.
    Add {
        #[command(flatten)]
        given: Given,
        /// The space to put it in, by its name. Left out, the only one there is.
        #[arg(long, value_name = "NAME", conflicts_with = "new")]
        to: Option<String>,
        /// A new space for it, with this name.
        #[arg(long, value_name = "NAME")]
        new: Option<String>,
        /// Do not ask again before it is kept.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(clap::Args)]
pub struct Given {
    /// The AI's answer in a file (`-`: from standard input), or a zip it made.
    /// If it came in several parts, each of them in order.
    #[arg(required = true, value_name = "ANSWER")]
    answer: Vec<PathBuf>,
    /// The pages you gave the AI, in the same order: a PDF, or photos. They
    /// are kept with it, so that each row can be checked against its page.
    #[arg(long, num_args = 1.., value_name = "FILES")]
    pages: Vec<PathBuf>,
}

/// The most a file given here may be.
const MOST_FILE: u64 = 64 * 1024 * 1024;

/// An answer that was read, and all that it needs.
struct Came {
    app: Arc<App>,
    answer: Answer,
    laid: Laid,
    /// Where each file it needs is, by the name it has there.
    files: HashMap<String, PathBuf>,
    /// Holds them until they are put in.
    _dir: tempfile::TempDir,
}

pub fn run(paths: &Paths, cmd: ImportCmd) -> anyhow::Result<()> {
    match cmd {
        ImportCmd::Text { app, say } => {
            let form = form(&*named(&app)?)?;
            eprintln!(
                "Copy the text below to any AI, together with your PDF or photos. What you give \
                 it goes to whoever makes that AI; Cardinal sends nothing.\n"
            );
            let text = form.question(say.as_deref().unwrap_or_default());
            std::io::stdout().write_all(text.as_bytes())?;
            Ok(())
        }
        ImportCmd::Folder { dir, app, say } => {
            folder(&dir, &app, say.as_deref().unwrap_or_default())
        }
        ImportCmd::Next { dir } => {
            let step = Folder::open(&dir)
                .and_then(|mut f| f.next(&cut))
                .map_err(not)?;
            println!("{}", printable_lines(&step));
            Ok(())
        }
        ImportCmd::Check(given) => match &given.answer[..] {
            [dir] if dir.is_dir() => {
                let (said, wrong) = Folder::open(dir).map_err(not)?.check();
                println!("{}", printable_lines(&said));
                match wrong {
                    0 => Ok(()),
                    _ => std::process::exit(1),
                }
            }
            _ => shown(&came(&given)?),
        },
        ImportCmd::Add {
            given,
            to,
            new,
            yes,
        } => {
            let c = came(&given)?;
            shown(&c)?;
            if c.answer.go_on.is_some() {
                bail!("the answer stops before its end, so nothing is kept yet");
            }
            add(paths, &c, to, new, yes)
        }
    }
}

fn not(why: String) -> anyhow::Error {
    anyhow!("{}", printable(why.trim_end_matches('.')))
}

/// Gets a folder ready for an agent (D380).
fn folder(dir: &Path, app: &[String], say: &str) -> anyhow::Result<()> {
    let apps = opens::folder::applications(app).map_err(not)?;
    let work = tempfile::tempdir()?;
    let done = Folder::ready(dir, &apps, say, &picture, work.path(), |path| {
        eprintln!("{}", printable(path));
    })
    .map_err(not)?;
    for (name, why) in &done.passed {
        println!("Not taken: {}: {}", printable(name), printable(why));
    }
    let new = match done.new.len() {
        0 => "Nothing is new".to_owned(),
        1 => "1 is new".to_owned(),
        n => format!("{n} are new"),
    };
    println!("\n{new}, and {} were there already.", done.there);
    if done.unread > 0 {
        println!(
            "{} pages are only pictures. An agent that can see types them up first.",
            done.unread
        );
        println!(
            "{}",
            match done.print {
                true => "This computer read them too, and the two are compared.",
                false =>
                    "Nothing on this computer reads print, so the agent types each page up \
                     twice, and the two are compared. What it misreads both times, nobody sees. \
                     `docs/install.md` says what to add.",
            }
        );
    }
    let at = std::path::absolute(&done.at).unwrap_or(done.at);
    println!(
        "\nPoint an agent at {}\nand tell it: Read {} and do what it says.\n\n\
         What it reads goes to whoever makes that agent. Only one that runs on your own computer \
         keeps it there. Cardinal sends nothing. A pattern you bought is for your own use.",
        printable(&at.display().to_string()),
        opens::folder::FIRST
    );
    Ok(())
}

/// A picture made anew as a JPEG, upright and at most this long on each side.
/// What a camera wrote beside it stays behind.
fn picture(b: &[u8], side: u32) -> Result<Vec<u8>, String> {
    let mut p = opened(b)?;
    if p.width().max(p.height()) > side {
        p = p.resize(side, side, image::imageops::FilterType::CatmullRom);
    }
    jpeg(&p)
}

/// A piece of a picture, made large enough to be read.
fn cut(b: &[u8], [left, top, right, end]: [u32; 4]) -> Result<Vec<u8>, String> {
    let p = opened(b)?;
    let (left, top) = (left.min(p.width() - 1), top.min(p.height() - 1));
    let p = p.crop_imm(
        left,
        top,
        right.saturating_sub(left).max(1),
        end.saturating_sub(top).max(1),
    );
    let most = (1600 / p.width().max(1))
        .min(300 / p.height().max(1))
        .clamp(1, 4);
    jpeg(&p.resize(
        p.width() * most,
        p.height() * most,
        image::imageops::FilterType::CatmullRom,
    ))
}

fn jpeg(p: &image::DynamicImage) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let jpeg = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85);
    let made = p.to_rgb8().write_with_encoder(jpeg);
    made.map_err(|e| format!("a picture could not be made: {e}"))?;
    Ok(out)
}

/// A picture, upright.
fn opened(b: &[u8]) -> Result<image::DynamicImage, String> {
    use image::ImageDecoder;
    let no = |e: image::ImageError| format!("this picture cannot be read: {e}");
    let mut r = image::ImageReader::new(std::io::Cursor::new(b))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    let mut most = image::Limits::default();
    (most.max_image_width, most.max_image_height) = (Some(20_000), Some(20_000));
    most.max_alloc = Some(512 * 1024 * 1024);
    r.limits(most);
    let mut d = r.into_decoder().map_err(no)?;
    let turned = d.orientation().map_err(no)?;
    let mut p = image::DynamicImage::from_decoder(d).map_err(no)?;
    p.apply_orientation(turned);
    Ok(p)
}

fn named(name: &str) -> anyhow::Result<Arc<App>> {
    let mut all = opens::apps();
    let at = all
        .iter()
        .position(|a| a.doc.name.eq_ignore_ascii_case(name));
    match at {
        Some(at) => Ok(all.swap_remove(at)),
        None => {
            let names: Vec<&str> = all.iter().map(|a| a.doc.name.as_str()).collect();
            bail!(
                "there is no “{}” here: say one of {}",
                printable(name),
                names.join(", ")
            )
        }
    }
}

fn form(app: &App) -> anyhow::Result<Form> {
    Form::of(&app.encoded).ok_or_else(|| anyhow!("{} cannot be brought in this way", app.doc.name))
}

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut b = Vec::new();
    let why = || format!("{} cannot be read", path.display());
    let from: Box<dyn Read> = match path == Path::new("-") {
        true => Box::new(std::io::stdin()),
        false => Box::new(std::fs::File::open(path).with_context(why)?),
    };
    from.take(MOST_FILE + 1)
        .read_to_end(&mut b)
        .with_context(why)?;
    if b.len() as u64 > MOST_FILE {
        bail!("{} is larger than 64 MB", path.display());
    }
    Ok(b)
}

fn came(given: &Given) -> anyhow::Result<Came> {
    let dir = tempfile::tempdir()?;
    let mut texts = Vec::new();
    let mut files: HashMap<String, PathBuf> = HashMap::new();
    for (i, path) in given.answer.iter().enumerate() {
        let b = read(path)?;
        if import::package::is_zip(&b) {
            let p = import::package::open(&b).map_err(|why| anyhow!(why))?;
            texts.push(p.answer);
            for (n, (name, picture)) in p.pictures.into_iter().enumerate() {
                let at = dir.path().join(format!("p{i}-{n}"));
                std::fs::write(&at, clean(&picture, &name)?)?;
                files.insert(format!("file:{name}"), at);
            }
        } else {
            texts.push(String::from_utf8_lossy(&b).into_owned());
        }
    }
    let mut many = 0;
    for path in &given.pages {
        for page in pages(path, dir.path(), import::MOST_PAGES - many)? {
            many += 1;
            files.insert(format!("page:{many}"), page);
        }
    }
    let name = texts.iter().find_map(|t| import::application(t));
    let name = name.ok_or_else(|| {
        anyhow!("there is nothing in that answer in the form Cardinal asks for: give the AI the text again")
    })?;
    let app = named(name)?;
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    let answer = form(&app)?.read(&texts).map_err(|e| {
        if e.mend.is_empty() {
            return anyhow!("{}", printable(&e.why));
        }
        anyhow!(
            "{}\n\nTell the AI this:\n\n{}",
            printable(&e.why),
            printable_lines(&e.mend)
        )
    })?;
    let named = files.keys().filter_map(|f| f.strip_prefix("file:"));
    let pages = Pages {
        many: many as u32,
        named: named.map(str::to_owned).collect(),
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let laid = answer.things(&pages, now.as_millis() as i64);
    Ok(Came {
        app,
        answer,
        laid,
        files,
        _dir: dir,
    })
}

/// A picture without what a camera or a program wrote beside it: where it was
/// taken, when, and by what (D371).
fn clean(b: &[u8], name: &str) -> anyhow::Result<Vec<u8>> {
    let clean = cardinal_space::picture::clean(b);
    let c = clean.map_err(|why| anyhow!("{}: {why}", printable(name)))?;
    Ok(c.bytes)
}

/// The pages in a file, each as a picture of its own, at most `most`.
fn pages(path: &Path, dir: &Path, most: usize) -> anyhow::Result<Vec<PathBuf>> {
    let b = read(path)?;
    let shown = path.display().to_string();
    let part = tempfile::tempdir_in(dir)?.keep();
    let over = || anyhow!("that is more than {} pages", import::MOST_PAGES);
    if !opens::pdf::is_pdf(&b) {
        if most == 0 {
            return Err(over());
        }
        let at = part.join("page");
        std::fs::write(&at, clean(&b, &shown)?)?;
        return Ok(vec![at]);
    }
    let pdf = part.join("in.pdf");
    std::fs::write(&pdf, &b)?;
    let all = opens::pdf::pages(&pdf, &part, most)
        .map_err(|why| anyhow!("{shown}: {}", why.trim_end_matches('.')))?;
    if all.len() > most {
        return Err(over());
    }
    for p in &all {
        let b = std::fs::read(p)?;
        std::fs::write(p, clean(&b, &shown)?)?;
    }
    Ok(all)
}

fn printable_lines(s: &str) -> String {
    let all: Vec<String> = s.lines().map(printable).collect();
    all.join("\n")
}

/// What would be kept, and all that the person may want to look at first.
fn shown(c: &Came) -> anyhow::Result<()> {
    for line in c.answer.summary(&c.laid) {
        println!("{}", printable(&line));
    }
    let tell = |what: &str, all: &[String]| {
        if !all.is_empty() {
            println!("\n{what}");
            all.iter().for_each(|w| println!("  {}", printable(w)));
        }
    };
    tell("What repeats:", &c.answer.repeats());
    tell("The AI is not sure of:", &c.answer.unsure);
    tell("Not taken in:", &c.answer.passed_over);
    tell("Look at this on the page:", &c.answer.odd);
    tell("Missing:", &c.laid.missing);
    if let Some(again) = c.answer.look_again() {
        println!(
            "\nYou can have the AI look again. Tell it:\n\n{}",
            printable_lines(&again)
        );
    }
    if let Some(go_on) = &c.answer.go_on {
        println!(
            "\nThe answer stops before its end. Tell the AI:\n\n{}",
            printable_lines(go_on)
        );
        println!("\nThen give both parts here, one after the other.");
    }
    Ok(())
}

fn add(
    paths: &Paths,
    c: &Came,
    to: Option<String>,
    new: Option<String>,
    yes: bool,
) -> anyhow::Result<()> {
    let socket = paths.socket.clone();
    let way = Way {
        name: "Cardinal",
        apps: vec![c.app.clone()],
        dial: Arc::new(move || opens::own(&socket)),
        tell: Arc::new(|_| {}),
        dir: c._dir.path().to_owned(),
        kept: c._dir.path().to_owned(),
    };
    let mut line = Bring::open(&way, c.app.clone()).map_err(not)?;
    let there = line.spaces().map_err(not)?;
    let app = &c.app.doc.name;
    let (space, name) = match (&to, &new) {
        (_, Some(new)) => (None, new.clone()),
        (Some(to), None) => {
            let same = |s: &&(String, String)| s.1.eq_ignore_ascii_case(to) || s.0 == *to;
            let mut all = there.iter().filter(same);
            match (all.next(), all.next()) {
                (Some((id, name)), None) => (Some(id.clone()), name.clone()),
                (Some(_), Some(_)) => bail!("two spaces are called {to}: rename one of them first"),
                _ => bail!("there is no space of {app} called {to} that you can write in"),
            }
        }
        (None, None) => match &there[..] {
            [] => (None, app.clone()),
            [(id, name)] => (Some(id.clone()), name.clone()),
            all => {
                let names: Vec<String> = all.iter().map(|s| printable(&s.1)).collect();
                bail!("say which with --to: {}", names.join(", "))
            }
        },
    };
    let what = match space {
        Some(_) => format!("Keep it in {}?", printable(&name)),
        None => format!("Keep it in a new space called {}?", printable(&name)),
    };
    if !yes {
        let said = prompt(&format!("\n{what} [y/N] "))?;
        if !said.to_lowercase().starts_with('y') {
            println!("Nothing is kept.");
            return Ok(());
        }
    }
    let space = match space {
        Some(id) => id,
        None => line.start(&name).map_err(not)?,
    };
    line.put(&space, &c.laid.things, &c.files, |_, _| {})
        .map_err(not)?;
    println!("It is in {}.", printable(&name));
    Ok(())
}
