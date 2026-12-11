//! A name for the exec sandbox's user.
//!
//! `exec` runs as the operator's uid and gid, so it writes the workspace
//! the operator owns, and the default image names no user or group
//! there, so `whoami`, `id -un` and anything else that looks the uid up
//! by name fails inside the container. The image's own `/etc/passwd`
//! and `/etc/group` are read without running the image, an entry for
//! the uid and one for the gid is added where the image has none, and
//! the result is bound read-only over the two files. The root stays
//! read-only and the uid is unchanged; an image that already names the
//! uid is left as it is.

/// The uid and gid `exec` runs as in place of 0: it never runs as root.
pub(crate) const SANDBOX_ID: u32 = 1000;

/// The user and group `exec` runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SandboxUser {
    pub uid: u32,
    pub gid: u32,
}

impl SandboxUser {
    /// The operator's own uid and gid, which own the workspace.
    pub(crate) fn of_operator() -> Self {
        let (uid, gid) = wirken_sandbox::operator_ids();
        Self::for_ids(uid, gid)
    }

    /// `uid` and `gid`, each replaced by [`SANDBOX_ID`] where it is 0.
    /// An operator who is root gets a sandbox that is not.
    pub(crate) fn for_ids(uid: u32, gid: u32) -> Self {
        let unprivileged = |id| if id == 0 { SANDBOX_ID } else { id };
        Self {
            uid: unprivileged(uid),
            gid: unprivileged(gid),
        }
    }
}

/// The name the sandbox user and group take where the image has none
/// at their ids, unless the image already uses it for another id.
const NAMES: [&str; 2] = ["wirken", "wirken-sandbox"];

/// `passwd` with an entry for `user`, or `None` when it names that uid
/// already. The home is `/`, which is what the runtime sets `HOME` to
/// for a uid it cannot find, so adding the entry does not move it.
pub(crate) fn with_sandbox_user(passwd: &str, user: SandboxUser) -> Option<String> {
    let entries: Vec<Vec<&str>> = passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .collect();
    if entries
        .iter()
        .any(|f| f.get(2).and_then(|u| u.parse::<u32>().ok()) == Some(user.uid))
    {
        return None;
    }
    let name = free_name(entries.iter().filter_map(|f| f.first().copied()))?;
    Some(format!(
        "{}{name}:x:{}:{}:wirken sandbox:/:/bin/sh\n",
        with_final_newline(passwd),
        user.uid,
        user.gid
    ))
}

/// `group` with an entry for `gid`, or `None` when it names that gid
/// already.
pub(crate) fn with_sandbox_group(group: &str, gid: u32) -> Option<String> {
    let entries: Vec<Vec<&str>> = group
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .collect();
    if entries
        .iter()
        .any(|f| f.get(2).and_then(|g| g.parse::<u32>().ok()) == Some(gid))
    {
        return None;
    }
    let name = free_name(entries.iter().filter_map(|f| f.first().copied()))?;
    Some(format!("{}{name}:x:{gid}:\n", with_final_newline(group)))
}

fn free_name<'a>(taken: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    let taken: Vec<&str> = taken.collect();
    NAMES.into_iter().find(|n| !taken.contains(n))
}

fn with_final_newline(text: &str) -> String {
    if text.is_empty() || text.ends_with('\n') {
        text.to_string()
    } else {
        format!("{text}\n")
    }
}

/// The contents of the first regular file in a tar archive, as the
/// runtime sends one path of a container. Extended headers before it
/// are skipped; a link or anything else in its place is `None`.
pub(crate) fn first_file(archive: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    while at + 512 <= archive.len() {
        let header = &archive[at..at + 512];
        if header.iter().all(|b| *b == 0) {
            return None;
        }
        let size = octal(&header[124..136])?;
        let body = at + 512;
        let next = body.checked_add(size.div_ceil(512) * 512)?;
        match header[156] {
            b'0' | 0 => return archive.get(body..body + size).map(<[u8]>::to_vec),
            // PAX extended and global headers describe the entry that
            // follows them.
            b'x' | b'g' => at = next,
            _ => return None,
        }
    }
    None
}

fn octal(field: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(field).ok()?;
    let digits = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if digits.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(digits, 8).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOKWORM_PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

    const AT_1000: SandboxUser = SandboxUser {
        uid: 1000,
        gid: 1000,
    };

    #[test]
    fn the_sandbox_user_is_the_operator_and_never_root() {
        assert_eq!(
            SandboxUser::for_ids(1001, 127),
            SandboxUser {
                uid: 1001,
                gid: 127
            }
        );
        assert_eq!(SandboxUser::for_ids(0, 0), AT_1000);
        assert_eq!(
            SandboxUser::for_ids(501, 0),
            SandboxUser {
                uid: 501,
                gid: 1000
            }
        );
        let (uid, gid) = wirken_sandbox::operator_ids();
        assert_eq!(SandboxUser::of_operator(), SandboxUser::for_ids(uid, gid));
    }

    #[test]
    fn an_entry_is_added_at_the_users_own_ids() {
        let user = SandboxUser {
            uid: 1001,
            gid: 127,
        };
        assert!(
            with_sandbox_user(BOOKWORM_PASSWD, user)
                .unwrap()
                .ends_with("wirken:x:1001:127:wirken sandbox:/:/bin/sh\n")
        );
        assert_eq!(
            with_sandbox_group("root:x:0:\n", 127).unwrap(),
            "root:x:0:\nwirken:x:127:\n"
        );
        // An image that names 1000 names nothing at 1001.
        let passwd = format!("{BOOKWORM_PASSWD}node:x:1000:1000::/home/node:/bin/bash\n");
        assert!(with_sandbox_user(&passwd, user).is_some());
    }

    #[test]
    fn an_image_with_nobody_at_1000_gains_the_sandbox_user_and_keeps_its_own() {
        let passwd = with_sandbox_user(BOOKWORM_PASSWD, AT_1000).expect("an entry is added");
        assert!(
            passwd.starts_with(BOOKWORM_PASSWD),
            "the image's users stay"
        );
        assert!(passwd.ends_with("wirken:x:1000:1000:wirken sandbox:/:/bin/sh\n"));
        let group = with_sandbox_group("root:x:0:\nnogroup:x:65534:", 1000).expect("added");
        assert_eq!(group, "root:x:0:\nnogroup:x:65534:\nwirken:x:1000:\n");
    }

    #[test]
    fn an_image_that_names_1000_is_left_as_it_is() {
        let passwd = format!("{BOOKWORM_PASSWD}node:x:1000:1000::/home/node:/bin/bash\n");
        assert_eq!(with_sandbox_user(&passwd, AT_1000), None);
        assert_eq!(with_sandbox_group("node:x:1000:\n", 1000), None);
    }

    #[test]
    fn a_name_the_image_uses_for_another_id_is_not_taken() {
        let passwd = "wirken:x:2000:2000::/:/bin/sh\n";
        assert!(
            with_sandbox_user(passwd, AT_1000)
                .unwrap()
                .ends_with("wirken-sandbox:x:1000:1000:wirken sandbox:/:/bin/sh\n")
        );
    }

    fn tar_entry(name: &str, typeflag: u8, body: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}\0", body.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[156] = typeflag;
        let mut out = header.to_vec();
        out.extend_from_slice(body);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    #[test]
    fn the_file_is_read_out_of_the_archive_past_an_extended_header() {
        let mut archive = tar_entry(
            "PaxHeaders/passwd",
            b'x',
            b"30 mtime=1764400000.123456789\n",
        );
        archive.extend(tar_entry("passwd", b'0', BOOKWORM_PASSWD.as_bytes()));
        archive.extend([0u8; 1024]);
        assert_eq!(first_file(&archive).unwrap(), BOOKWORM_PASSWD.as_bytes());
        assert_eq!(
            first_file(&tar_entry("passwd", b'2', b"")),
            None,
            "a link is not read"
        );
        assert_eq!(first_file(&[0u8; 1024]), None);
    }
}
