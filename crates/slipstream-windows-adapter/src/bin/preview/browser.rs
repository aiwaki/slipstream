//! Disposable browser sessions or an explicit launch of installed Discord.
//! No default browser, PATH lookup, remote debugging or system proxy changes.
use crate::relay::Scope;
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::Command;

fn browser_command(exe: &Path, profile: &Path, port: u16, token: &str) -> io::Result<Command> {
    launch_command(exe, profile, port, token, Scope::Preview)
}

// No machine or profile change. The gallery keeps its original two HTTPS
// destinations. Voice control is only for the signed Discord client.
fn proxy_arg(port: u16, scope: Scope) -> String {
    use std::fmt::Write;
    if scope == Scope::Preview {
        return format!("--proxy-server=http://127.0.0.1:{port}");
    }
    let control = if scope == Scope::DiscordClient {
        r"(/^wss:\/\/[^/:]+(:443)?\//.test(url)&&/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.discord\.media$/.test(host))||"
    } else {
        ""
    };
    let script = format!(
        "function FindProxyForURL(url,host){{if({control}url.indexOf('https://')===0&&(host==='cdn.discordapp.com'||host==='media.discordapp.net'))return 'PROXY 127.0.0.1:{port}';return 'DIRECT';}}"
    );
    let mut arg = String::from("--proxy-pac-url=data:application/x-ns-proxy-autoconfig,");
    for byte in script.bytes() {
        write!(arg, "%{byte:02X}").unwrap();
    }
    arg
}

fn launch_command(
    exe: &Path,
    profile: &Path,
    port: u16,
    token: &str,
    scope: Scope,
) -> io::Result<Command> {
    if port == 0
        || !(1..=128).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid preview address",
        ));
    }
    let mut user_data = OsString::from("--user-data-dir=");
    user_data.push(profile);
    let mut command = Command::new(exe);
    command
        .arg(user_data)
        .arg(proxy_arg(port, scope))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-mode",
            "--disable-background-networking",
            "--disable-sync",
            "--new-window",
        ])
        .arg(format!("http://127.0.0.1:{port}/{token}/"));
    Ok(command)
}

#[cfg(all(windows, test))]
pub(super) use native::discord_render;
#[cfg(all(windows, test))]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum DiscordPage {
    Login,
    App,
    Updater,
    Avatars,
    Stickers,
    Voice(u16),
}

// Hold the load event with a local pending image until the first server
// frame or the deadline. No credentials, voice Identify or UDP packets.
#[cfg(all(windows, test))]
fn voice_page(wait_port: u16) -> io::Result<String> {
    let invalid = || {
        io::Error::other("expected SLIPSTREAM_TEST_VOICE_HOST with one label under discord.media")
    };
    let host = std::env::var("SLIPSTREAM_TEST_VOICE_HOST").map_err(|_| invalid())?;
    let label = host.strip_suffix(".discord.media").ok_or_else(invalid)?;
    if !(1..=63).contains(&label.len())
        || label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid());
    }
    Ok(
        r#"<!doctype html><body data-voice="pending"><img id="hold" src="http://127.0.0.1:PORT/">
<script>
const ws = new WebSocket('wss://HOST:443/?v=8');
function finish(stage) {
    if (['opened', 'pending'].includes(document.body.dataset.voice)) {
        document.body.dataset.voice = stage;
    }
    document.getElementById('hold').removeAttribute('src');
    ws.close();
}
ws.onopen = () => document.body.dataset.voice = 'opened';
ws.onerror = () => finish('error');
ws.onmessage = event => {
    const msg = JSON.parse(event.data);
    finish(msg.op === 8 && msg.d?.heartbeat_interval > 0 ? 'hello' : 'other');
};
setTimeout(() => finish('timeout'), 15000);
</script></body>"#
            .replace("HOST", &host)
            .replace("PORT", &wait_port.to_string()),
    )
}

#[path = "browser/gallery.rs"]
pub(crate) mod gallery;

// Same twelve public thumbnails as Test-SlipstreamDiscordThumbnails.
// One page lets the browser choose connection reuse as it normally would.
const THUMBNAILS: [&str; 12] = [
    "781291131828699156",
    "781291442961383434",
    "781291606493495306",
    "781321379546398740",
    "781321702805340200",
    "781321874650562560",
    "781321970301796372",
    "781322427820277791",
    "781322566060343296",
    "781322673527193620",
    "781322765641973770",
    "781322967127818240",
];

fn sticker_page() -> String {
    let mut html = String::from("data:text/html,<body>");
    for id in THUMBNAILS {
        html.push_str(&format!(
            "<img alt='pending' src='https://cdn.discordapp.com/stickers/{id}.webp?size=160' \
             onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight' \
             onerror='this.alt=&quot;failed&quot;'>"
        ));
    }
    html
}

#[test]
fn sticker_page_has_twelve_distinct_thumbnails_without_success_markers() {
    let page = sticker_page();
    let urls: std::collections::HashSet<_> = page
        .split('\'')
        .filter(|s| {
            s.starts_with("https://cdn.discordapp.com/stickers/") && s.ends_with(".webp?size=160")
        })
        .collect();
    assert_eq!(urls.len(), 12);
    assert_eq!(page.matches("<img alt='pending'").count(), 12);
    assert!(!page.contains("160x160"));
}
#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
#[path = "browser/discord.rs"]
mod discord;

#[cfg(windows)]
pub(super) use native::launch;

#[cfg(windows)]
mod native {
    use super::Scope;
    use super::{browser_command, io, OsString, Path};
    use std::fs::{self, File};
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Component, PathBuf, Prefix};
    use std::process::Child;
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Globalization::lstrlenW;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86,
        SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY,
    };

    fn known_folder(id: &GUID) -> io::Result<PathBuf> {
        let mut raw = null_mut();
        // The shell returns a CoTaskMem-allocated, NUL-terminated UTF-16 string.
        let result =
            unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as u32, null_mut(), &mut raw) };
        let path = if result >= 0 && !raw.is_null() {
            let units = unsafe { std::slice::from_raw_parts(raw, lstrlenW(raw) as usize) };
            Some(PathBuf::from(OsString::from_wide(units)))
        } else {
            None
        };
        unsafe { CoTaskMemFree(raw.cast()) };
        let path = path.ok_or_else(|| io::Error::other("Windows folder unavailable"))?;
        if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || !path.is_absolute()
        {
            return Err(io::Error::other("expected a local Windows folder"));
        }
        plain_path(&path, true)?;
        Ok(path)
    }

    // Reject junctions and symlinks in the installation and profile paths.
    fn plain_path(path: &Path, directory: bool) -> io::Result<()> {
        for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let info = fs::symlink_metadata(part)?;
            if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || info.is_dir() != (part != path || directory)
            {
                return Err(io::Error::other("unexpected Windows path"));
            }
        }
        Ok(())
    }

    fn installed_browser() -> io::Result<PathBuf> {
        let roots = [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
            .iter()
            .filter_map(|id| known_folder(id).ok())
            .collect::<Vec<_>>();
        for relative in [
            r"Microsoft\Edge\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
        ] {
            for root in &roots {
                let exe = root.join(relative);
                if plain_path(&exe, false).is_ok() {
                    return Ok(exe);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Edge or Chrome required in Program Files",
        ))
    }

    struct Profile {
        path: PathBuf,
        // Deny rename/deletion of this directory until recursive work is done.
        pin: File,
    }

    fn directory_id(file: &File) -> io::Result<(u32, u32, u32)> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The borrowed handle remains open throughout this call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            != FILE_ATTRIBUTE_DIRECTORY
        {
            return Err(io::Error::other("unexpected profile directory"));
        }
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }

    fn pin_directory(path: &Path) -> io::Result<File> {
        plain_path(path, true)?;
        File::options()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(path)
    }

    impl Profile {
        fn create(path: PathBuf) -> io::Result<Self> {
            // Exclusive creation. Never adopt or clean a pre-existing directory.
            fs::create_dir(&path)?;
            match pin_directory(&path) {
                Ok(pin) => Ok(Self { path, pin }),
                Err(error) => {
                    let _ = fs::remove_dir(path);
                    Err(error)
                }
            }
        }

        fn clear_contents(&self) -> io::Result<()> {
            let current = pin_directory(&self.path)?;
            if directory_id(&current)? != directory_id(&self.pin)? {
                return Err(io::Error::other("preview folder identity changed"));
            }
            for entry in fs::read_dir(&self.path)? {
                let entry = entry?;
                let attributes = entry.metadata()?.file_attributes();
                if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                    fs::remove_file(entry.path())?;
                } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    fs::remove_dir(entry.path())?;
                } else {
                    fs::remove_dir_all(entry.path())?;
                }
            }
            Ok(())
        }

        fn remove(self) -> io::Result<()> {
            // A utility process can briefly hold a database after the browser exits.
            let deadline = Instant::now() + Duration::from_secs(2);
            while let Err(error) = self.clear_contents() {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            drop(self.pin);
            fs::remove_dir(self.path)
        }
    }

    pub(crate) struct Browser {
        pub(crate) child: Child,
        // A real Discord user profile is never managed by this preview.
        profile: Option<Profile>,
    }

    impl Browser {
        // Do not clean a live browser's files on early return or unwinding.
        pub(crate) fn cleanup(mut self) -> io::Result<()> {
            if self.child.try_wait()?.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "browser is still running",
                ));
            }
            self.profile.map_or(Ok(()), Profile::remove)
        }
    }

    pub(crate) fn launch(
        port: u16,
        token: &str,
        pages: crate::Pages,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))] controller: Option<
            &crate::lease::Monitor,
        >,
    ) -> io::Result<Browser> {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if pages == crate::Pages::DiscordClient {
            let root = known_folder(&FOLDERID_LocalAppData)
                .map_err(|_| crate::discord_start::Failure::Folder.error())?
                .join("Discord");
            return Ok(Browser {
                child: super::discord::launch(&root, port, controller)?,
                profile: None,
            });
        }
        let exe = installed_browser()?;
        let path = known_folder(&FOLDERID_LocalAppData)?
            .join(format!("Slipstream-Preview-{}", super::super::random_id()?));
        if pages.is_gallery() {
            return render(
                &exe,
                path,
                port,
                if pages == crate::Pages::ScopedGallery {
                    Scope::Gallery
                } else {
                    Scope::Preview
                },
                |command, root| {
                    // WebCrypto and ImageDecoder need a secure context. Use wall
                    // time while both independent HTTPS transfers are active.
                    let file = root.join("discord-gallery.html");
                    fs::write(&file, super::gallery::page())?;
                    command.arg("--timeout=13000").arg(file);
                    Ok(())
                },
            );
        }
        let mut command = browser_command(&exe, &path, port, token)?;
        if pages == crate::Pages::Examples {
            command.args([
                "https://example.com/",
                "https://github.com/",
                "https://www.testglider.com/en",
            ]);
        } else if pages == crate::Pages::Media {
            command.args(["https://www.youtube.com/", "https://discord.com/login"]);
        }
        let profile = Profile::create(path)?;
        match command.spawn() {
            Ok(child) => Ok(Browser {
                child,
                profile: Some(profile),
            }),
            Err(error) => {
                profile.remove()?;
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn discord_render(port: u16, page: super::DiscordPage) -> io::Result<Browser> {
        let exe = installed_browser()?;
        let path = known_folder(&FOLDERID_LocalAppData)?
            .join(format!("Slipstream-Preview-{}", crate::random_id()?));
        let scope = if matches!(page, super::DiscordPage::Voice(_)) {
            Scope::DiscordClient
        } else {
            Scope::Preview
        };
        render(&exe, path, port, scope, |command, root| {
            if let super::DiscordPage::Voice(wait_port) = page {
                let file = root.join("voice.html");
                fs::write(&file, super::voice_page(wait_port)?)?;
                command.arg("--timeout=18000").arg(file);
                return Ok(());
            }
            let stickers = super::sticker_page();
            command.args(["--virtual-time-budget=12000", "--timeout=24000"]).arg(
                match page {
                    super::DiscordPage::Updater => "https://updates.discord.com/",
                    super::DiscordPage::Login => "https://discord.com/login",
                    super::DiscordPage::Voice(_) => unreachable!(),
                    super::DiscordPage::App => "https://discord.com/app",
                    super::DiscordPage::Stickers => &stickers,
                    // A fixed public document with no external scripts or account data.
                    // Inspect the rendered dimensions, not the presence of the tags.
                    super::DiscordPage::Avatars => concat!(
                        "data:text/html,<body>",
                        "<img src='https://cdn.discordapp.com/embed/avatars/0.png' onload='this.alt=this.naturalWidth' >",
                        "<img src='https://cdn.discordapp.com/embed/avatars/1.png' onload='this.alt=this.naturalWidth' >",
                        "<img src='https://cdn.discordapp.com/embed/avatars/2.png' onload='this.alt=this.naturalWidth' >"
                    ),
                },
            );
            Ok(())
        })
    }

    fn render(
        exe: &Path,
        path: PathBuf,
        port: u16,
        scope: Scope,
        configure: impl FnOnce(&mut std::process::Command, &Path) -> io::Result<()>,
    ) -> io::Result<Browser> {
        let normal = super::launch_command(exe, &path, port, "unused", scope)?;
        let mut command = std::process::Command::new(exe);
        command
            .args(normal.get_args().take_while(|v| *v != "--new-window"))
            .args(["--headless=new", "--dump-dom"]);
        let profile = Profile::create(path)?;
        if let Err(error) = configure(&mut command, &profile.path) {
            profile.remove()?;
            return Err(error);
        }
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        match command.spawn() {
            Ok(child) => Ok(Browser {
                child,
                profile: Some(profile),
            }),
            Err(error) => {
                profile.remove()?;
                Err(error)
            }
        }
    }

    #[test]
    fn occupied_profile_is_never_reused_and_cleanup_preserves_neighbors() {
        let root = known_folder(&FOLDERID_LocalAppData).unwrap();
        let path = root.join(format!(
            "Slipstream-Preview-Test-{}",
            super::super::random_id().unwrap()
        ));
        let mut profile = Profile::create(path.clone()).unwrap();
        let sibling = path.with_extension("other");
        fs::create_dir(&sibling).unwrap();
        let sentinel = sibling.join("untouched");
        File::create_new(&sentinel).unwrap();
        profile.path = sibling.clone();
        assert!(profile.clear_contents().is_err());
        assert!(sentinel.is_file());
        profile.path = path.clone();
        fs::create_dir(path.join("Default")).unwrap();
        let file = path.join("Default").join("Preferences");
        fs::write(&file, "fixture").unwrap();
        assert!(Profile::create(path.clone()).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "fixture");
        assert!(fs::rename(&path, path.with_extension("moved")).is_err());
        profile.remove().unwrap();
        assert!(!path.exists());
        fs::remove_file(sentinel).unwrap();
        fs::remove_dir(sibling).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inline_script(arg: &str) -> String {
        arg.strip_prefix("--proxy-pac-url=data:application/x-ns-proxy-autoconfig,")
            .unwrap()
            .split('%')
            .skip(1)
            .map(|pair| char::from(u8::from_str_radix(pair, 16).unwrap()))
            .collect()
    }

    #[test]
    fn discord_client_adds_only_voice_wss_to_the_media_rule() {
        let media = inline_script(&proxy_arg(31415, Scope::Gallery));
        let client = inline_script(&proxy_arg(31415, Scope::DiscordClient));
        let voice = concat!(
            r"(/^wss:\/\/[^/:]+(:443)?\//.test(url)&&",
            r"/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.discord\.media$/.test(host))||"
        );
        assert!(client.contains(voice));
        assert_eq!(client.replacen(voice, "", 1), media);
    }

    #[test]
    fn scoped_gallery_uses_one_inline_rule_and_no_general_proxy() {
        let cmd = launch_command(
            Path::new("msedge.exe"),
            Path::new("isolated"),
            31415,
            "unused",
            Scope::Gallery,
        )
        .unwrap();
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        let proxy: Vec<_> = args.iter().filter(|a| a.starts_with("--proxy-")).collect();
        assert_eq!(proxy.len(), 1);
        let script = inline_script(proxy[0]);
        assert_eq!(
            script,
            concat!(
                "function FindProxyForURL(url,host){if(url.indexOf('https://')===0&&",
                "(host==='cdn.discordapp.com'||host==='media.discordapp.net'))",
                "return 'PROXY 127.0.0.1:31415';return 'DIRECT';}"
            )
        );
    }

    #[test]
    fn command_opens_only_the_local_start_page_in_an_isolated_browser() {
        let exe = Path::new(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe");
        let profile = Path::new(r"C:\Users\Иван И.\AppData\Local\Slipstream-Preview-123");
        let command = browser_command(exe, profile, 31415, "Abc_0-x").unwrap();
        assert_eq!(command.get_program(), exe);
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                r"--user-data-dir=C:\Users\Иван И.\AppData\Local\Slipstream-Preview-123",
                "--proxy-server=http://127.0.0.1:31415",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-mode",
                "--disable-background-networking",
                "--disable-sync",
                "--new-window",
                "http://127.0.0.1:31415/Abc_0-x/",
            ]
        );
    }

    #[test]
    fn rejects_nonlocal_or_ambiguous_start_arguments() {
        let exe = Path::new("browser.exe");
        let profile = Path::new("profile");
        assert!(browser_command(exe, profile, 0, "ok").is_err());
        for token in ["", "../a", "a?b", "//example.com", "a b", &"a".repeat(129)] {
            assert!(browser_command(exe, profile, 1234, token).is_err());
        }
    }
}
