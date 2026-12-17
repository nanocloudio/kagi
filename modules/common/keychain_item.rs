// One item of the keychain, as `keychain` seals it: its revision, the
// applications it allows and its fields, edited in place in one buffer.
//
// ```text
// [revision:u64][apps:u8][fields:u8][0:u8 ×6]
// [app_len:u8][app]                                × apps
// [kind:u8][name_len:u8][value_len:u16][name][value] × fields
// ```
//
// Integers are little-endian. A field is `contracts::secret::field`'s
// encoding, so what `PUT` hands over is stored as it came. The bytes are
// only ever read after they opened under the keychain's key, and are
// checked all the same: an item that does not parse is refused whole.

use fluxor_abi::contracts::secret::{
    app_ok, field, kind, APPS_MAX, FIELDS_ANSWER_MAX, FIELDS_MAX, FIELD_MAX, VALUE_MAX,
};

/// Longest item, as sealed.
pub const ITEM_MAX: usize = 16384;

const REVISION: usize = 0;
const APPS: usize = 8;
const FIELDS: usize = 9;
pub const HEADER: usize = 16;

const _: () = assert!(HEADER + field::HEADER + FIELD_MAX + VALUE_MAX <= ITEM_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The item would be longer than its buffer, or hold more fields or
    /// applications than the contract allows.
    Full,
    /// Bytes that are not an item, or fields that are not fields.
    Malformed,
}

/// An item in the first `len` bytes of `buf`.
pub struct Item<'a> {
    buf: &'a mut [u8],
    len: usize,
}

fn app_at(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let end = at + 1 + usize::from(*b.get(at)?);
    Some((b.get(at + 1..end)?, end))
}

/// Move `b[from..to]` to begin at `at`. Not `copy_within`: its bounds panic
/// carries a table of pointers, which a position-independent module cannot
/// hold. Ends that are out of bounds move nothing.
fn shift(b: &mut [u8], from: usize, to: usize, at: usize) {
    let n = to.saturating_sub(from);
    if to > b.len() || at > b.len() - n {
        return;
    }
    // From the end that the move does not write over before it is read.
    for i in 0..n {
        let i = if at < from { i } else { n - 1 - i };
        b[at + i] = b[from + i];
    }
}

impl<'a> Item<'a> {
    /// An item with no fields, allowing nobody.
    pub fn empty(buf: &'a mut [u8]) -> Option<Self> {
        buf.get_mut(..HEADER)?.fill(0);
        Some(Item { buf, len: HEADER })
    }

    /// The item in the first `len` bytes of `buf`, every part checked.
    pub fn parse(buf: &'a mut [u8], len: usize) -> Option<Self> {
        let b = buf.get(..len)?;
        let (apps, fields) = (*b.get(APPS)?, *b.get(FIELDS)?);
        if len < HEADER || usize::from(apps) > APPS_MAX || usize::from(fields) > FIELDS_MAX {
            return None;
        }
        let mut at = HEADER;
        for _ in 0..apps {
            let (app, next) = app_at(b, at)?;
            if !app_ok(app) {
                return None;
            }
            at = next;
        }
        let mut rest = b.get(at..)?;
        for _ in 0..fields {
            rest = field::parse(rest)?.1;
        }
        rest.is_empty().then_some(Item { buf, len })
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.buf[FIELDS] == 0
    }

    pub fn revision(&self) -> u64 {
        let mut r = [0u8; 8];
        r.copy_from_slice(&self.buf[REVISION..REVISION + 8]);
        u64::from_le_bytes(r)
    }

    pub fn next_revision(&mut self) {
        let r = self.revision().wrapping_add(1);
        self.buf[REVISION..REVISION + 8].copy_from_slice(&r.to_le_bytes());
    }

    /// Where `app` is listed, and where its entry ends.
    fn app_span(&self, app: &[u8]) -> Option<(usize, usize)> {
        let mut at = HEADER;
        for _ in 0..self.buf[APPS] {
            let (a, next) = app_at(self.bytes(), at)?;
            if a == app {
                return Some((at, next));
            }
            at = next;
        }
        None
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Where the fields begin.
    fn fields_at(&self) -> usize {
        let mut at = HEADER;
        for _ in 0..self.buf[APPS] {
            match app_at(self.bytes(), at) {
                Some((_, next)) => at = next,
                None => break,
            }
        }
        at
    }

    fn field_span(&self, name: &[u8]) -> Option<(usize, usize)> {
        let mut at = self.fields_at();
        for _ in 0..self.buf[FIELDS] {
            let (f, _) = field::parse(self.bytes().get(at..)?)?;
            if f.name == name {
                return Some((at, at + f.len()));
            }
            at += f.len();
        }
        None
    }

    /// Take `from..to` out, zeroing what the item no longer covers.
    fn cut(&mut self, from: usize, to: usize) {
        shift(self.buf, to, self.len, from);
        let end = self.len - (to - from);
        self.buf[end..self.len].fill(0);
        self.len = end;
    }

    pub fn allows(&self, app: &[u8]) -> bool {
        self.app_span(app).is_some()
    }

    pub fn allow(&mut self, app: &[u8]) -> Result<(), Refused> {
        if !app_ok(app) {
            return Err(Refused::Malformed);
        }
        if self.allows(app) {
            return Ok(());
        }
        let (at, n) = (self.fields_at(), 1 + app.len());
        if usize::from(self.buf[APPS]) == APPS_MAX || self.len + n > self.buf.len() {
            return Err(Refused::Full);
        }
        shift(self.buf, at, self.len, at + n);
        self.buf[at] = app.len() as u8;
        self.buf[at + 1..at + n].copy_from_slice(app);
        self.buf[APPS] += 1;
        self.len += n;
        Ok(())
    }

    pub fn deny(&mut self, app: &[u8]) {
        if let Some((from, to)) = self.app_span(app) {
            self.cut(from, to);
            self.buf[APPS] -= 1;
        }
    }

    /// The value of field `name`.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        let (from, to) = self.field_span(name)?;
        Some(field::parse(self.bytes().get(from..to)?)?.0.value)
    }

    /// Take field `name` out; whether there was one.
    pub fn remove(&mut self, name: &[u8]) -> bool {
        let Some((from, to)) = self.field_span(name) else {
            return false;
        };
        self.cut(from, to);
        self.buf[FIELDS] -= 1;
        true
    }

    /// Set every field in `fields`, replacing those of the same name.
    pub fn put(&mut self, fields: &[u8]) -> Result<(), Refused> {
        let mut rest = fields;
        while !rest.is_empty() {
            let (f, next) = field::parse(rest).ok_or(Refused::Malformed)?;
            self.remove(f.name);
            if usize::from(self.buf[FIELDS]) == FIELDS_MAX {
                return Err(Refused::Full);
            }
            let n = field::encode(&mut self.buf[self.len..], &f).ok_or(Refused::Full)?;
            self.len += n;
            self.buf[FIELDS] += 1;
            rest = next;
        }
        Ok(())
    }

    /// The contract's `FIELDS` answer: names and kinds, never a value.
    pub fn describe(&self, out: &mut [u8]) -> Option<usize> {
        let mut o = [0u8; FIELDS_ANSWER_MAX];
        let mut n = 2;
        o[0] = self.buf[FIELDS];
        o[1] = self.buf[APPS];
        let mut rest = self.bytes().get(self.fields_at()..)?;
        for _ in 0..self.buf[FIELDS] {
            let (f, next) = field::parse(rest)?;
            let end = n + 2 + f.name.len();
            let e = o.get_mut(n..end)?;
            e[0] = if f.kind == kind::PLAIN {
                kind::PLAIN
            } else {
                kind::SECRET
            };
            e[1] = f.name.len() as u8;
            e[2..].copy_from_slice(f.name);
            (n, rest) = (end, next);
        }
        // An application's entry is already in the answer's shape.
        let apps = self.bytes().get(HEADER..self.fields_at())?;
        o.get_mut(n..n + apps.len())?.copy_from_slice(apps);
        n += apps.len();
        out.get_mut(..n)?.copy_from_slice(&o[..n]);
        Some(n)
    }
}

/// What an item's file name ends in while it is being written: `~` and eight
/// hex digits. No item's name holds a `~`.
pub const TEMP: u8 = b'~';

/// The file an item named `name` is kept in: the name, its slashes as dots,
/// which no name holds.
pub fn file_name<'o>(name: &[u8], out: &'o mut [u8]) -> Option<&'o [u8]> {
    let o = out.get_mut(..name.len())?;
    for (to, &c) in o.iter_mut().zip(name) {
        *to = if c == b'/' { b'.' } else { c };
    }
    Some(o)
}

/// The item kept in file `file`, `None` for a file that is not an item's.
pub fn item_name<'o>(file: &[u8], out: &'o mut [u8]) -> Option<&'o [u8]> {
    let o = out.get_mut(..file.len())?;
    for (to, &c) in o.iter_mut().zip(file) {
        *to = match c {
            b'.' => b'/',
            b'/' => return None,
            c => c,
        };
    }
    fluxor_abi::contracts::secret::name_ok(o).then_some(o)
}
