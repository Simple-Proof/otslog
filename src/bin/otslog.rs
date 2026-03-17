use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::num::NonZero;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

use opentimestamps::timestamp::TimestampBuilder;
use opentimestamps::op::HashOp;
use opentimestamps::rpc;
use opentimestamps::timestamp::detached::{DetachedTimestampFile, FileDigest};

use rolling_timestamp::{Entry, Journal, JournalMut, IncrementalHasher};

fn parse_duration(arg: &str) -> Result<Duration, std::num::ParseFloatError> {
    let seconds = arg.parse()?;
    Ok(Duration::from_secs_f64(seconds))
}

#[derive(Parser, Debug)]
struct Cli {
    #[arg(short, long, action = clap::ArgAction::Count)]
    quiet: u8,

    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Stamp(StampArgs),
    Extract(ExtractArgs),
    List(ListArgs),
}

#[derive(Parser, Debug)]
struct StampArgs {
    #[arg(name = "FILE", required = true)]
    src_path: PathBuf,

    #[arg(name = "OTSLOG")]
    otslog_path: Option<PathBuf>,

    #[arg(short, long, name = "AGGREGATOR")]
    aggregators: Vec<String>,

    /// Timeout (seconds)
    #[arg(long, value_parser = parse_duration, default_value = "5.0")]
    timeout: Duration,

    /// Consider the timestamp complete if we get at least M attestations prior to the timeout
    #[arg(short, name = "M", default_value = "2")]
    min_attestations: NonZero<usize>,

    // Follow changes in the file, creating a new timestamp periodically if new data is written.
    #[arg(long, value_parser = parse_duration)]
    follow: Option<Duration>,

    /// Stop following after this many seconds with no new data
    #[arg(long, value_parser = parse_duration)]
    idle_timeout: Option<Duration>,
}

#[derive(Parser, Debug)]
struct ExtractArgs {
    #[arg(short = 'o', long)]
    offset: Option<u64>,

    /// Look up entry by unix timestamp instead of file offset
    #[arg(short = 't', long = "timestamp")]
    unix_timestamp: Option<u64>,

    #[arg(name = "FILE", required = true)]
    src_path: PathBuf,

    #[arg(name = "OTSLOG")]
    otslog_path: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct ListArgs {
    #[arg(name = "FILE", required = true)]
    src_path: PathBuf,

    #[arg(name = "OTSLOG")]
    otslog_path: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Cli::parse();

    let _verbosity: isize = (args.verbose as isize) - (args.quiet as isize);

    dbg!(&args);

    match args.command {
        Command::Stamp(args) => stamp_command(args).await,
        Command::Extract(args) => extract_command(args).await,
        Command::List(args) => list_command(args),
    }
}

async fn stamp_command(args: StampArgs) -> Result<(), Box<dyn std::error::Error>> {
    let src_fd = File::open(&args.src_path)?;

    let otslog_path = args.otslog_path.unwrap_or_else(||{
        let mut p = args.src_path.clone();
        p.add_extension("otslog");
        p
    });

    let mut otslog = match JournalMut::open(&otslog_path) {
        Ok(otslog) => otslog,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            JournalMut::create(&otslog_path)?
        },
        Err(err) => { return Err(err.into()); },
    };

    let last_entry = dbg!(otslog.last_entry()?);
    let mut last_stamped_idx: Option<u64> = last_entry.as_ref().map(|e| e.idx);

    let mut hasher = if let Some(last_entry) = last_entry {
        IncrementalHasher::from_fd_at_idx(src_fd, last_entry.idx, last_entry.midstate)?
    } else {
        IncrementalHasher::new(src_fd)
    };

    let mut idle_since: Option<tokio::time::Instant> = None;

    loop {
        let (midstate, digest, idx) = loop {
            if let Some(result) = hasher.hash_next_chunk()? {
                break result;
            }
        };

        let is_new_data = match last_stamped_idx {
            Some(last) => idx > last,
            None => true,
        };

        if is_new_data {
            idle_since = None;
            let nonce: [u8; 16] = rand::random();
            let ts = TimestampBuilder::new(digest)
                                      .append(&nonce[..])
                                      .hash(HashOp::Sha256);

            let digest: [u8; 32] = ts.result().try_into().expect("sha256 output is 32 bytes");

            let digest_ts = rpc::stamp_with_options(digest, Default::default()).await?;

            let (midstate, _) = midstate.to_parts();
            let unix_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let entry = Entry::new(idx, unix_time, midstate, ts.finish_with_timestamps([digest_ts]));

            otslog.write_entry(&entry)?;
            last_stamped_idx = Some(idx);
            let midstate_hex: String = midstate.iter().map(|b| format!("{b:02x}")).collect();
            eprintln!("Stamped offset={idx} time={unix_time} midstate={midstate_hex}");
        } else {
            let idle_start = *idle_since.get_or_insert_with(tokio::time::Instant::now);
            if let Some(idle_timeout) = args.idle_timeout {
                if idle_start.elapsed() >= idle_timeout {
                    eprintln!("Idle for {idle_timeout:?}, stopping");
                    return Ok(());
                }
            }
            eprintln!("No new data at offset {idx}");
        }

        match args.follow {
            Some(interval) => tokio::time::sleep(interval).await,
            None => return Ok(()),
        }
    }
}

async fn extract_command(args: ExtractArgs) -> Result<(), Box<dyn std::error::Error>> {
    let src_fd = File::open(&args.src_path)?;

    let otslog_path = args.otslog_path.unwrap_or_else(||{
        let mut p = args.src_path.clone();
        p.add_extension("otslog");
        p
    });

    let otslog = Journal::open(&otslog_path)?;

    let entry = match (args.offset, args.unix_timestamp) {
        (Some(offset), None) => otslog.get_entry(offset)?,
        (None, Some(time)) => otslog.get_entry_by_time(time)?,
        (Some(_), Some(_)) => {
            return Err("cannot specify both OFFSET and --timestamp".into());
        }
        (None, None) => {
            return Err("must specify either OFFSET or --timestamp".into());
        }
    };

    if let Some(entry) = entry {
        let truncated_src_path = {
            let stem = args.src_path.file_stem().unwrap_or_default().to_string_lossy();
            let ext = args.src_path.extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            args.src_path.with_file_name(format!("{stem}[{}]{ext}", entry.idx))
        };
        let mut truncated_src_fd = OpenOptions::new()
                                               .create_new(true)
                                               .write(true)
                                               .open(&truncated_src_path)?;

        let written = io::copy(&mut src_fd.take(entry.idx), &mut truncated_src_fd)?;
        assert_eq!(written, entry.idx); // TODO: how should we handle this?

        let truncated_src_ots_path = dbg!(dbg!(&truncated_src_path).with_added_extension("ots"));
        let mut truncated_src_ots_fd = OpenOptions::new()
                                                   .create_new(true)
                                                   .write(true)
                                                   .open(&truncated_src_ots_path)?;

        let ts_proof = entry.timestamp.map_msg(|digest|
            FileDigest::Sha256(digest.to_byte_array())
        );
        let detached_ts_proof = DetachedTimestampFile::new(ts_proof);

        detached_ts_proof.serialize(&mut truncated_src_ots_fd)?;
    } else {
        panic!("out of range");
    }

    Ok(())
}

fn list_command(args: ListArgs) -> Result<(), Box<dyn std::error::Error>> {
    let otslog_path = args.otslog_path.unwrap_or_else(|| {
        let mut p = args.src_path.clone();
        p.add_extension("otslog");
        p
    });

    let otslog = Journal::open(&otslog_path)?;

    for (i, result) in otslog.entries().into_iter().enumerate() {
        let entry = result?;
        println!("{i}\toffset={}\ttime={}\tdigest={:?}", entry.idx, entry.unix_time, entry.timestamp.msg());
    }

    Ok(())
}
