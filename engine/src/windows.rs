// Windows read-only adapter: P0 attribute/identity queries + handle-relative traversal.
use crate::{backend::{Child,ScanBackend},model::{Identity,Kind,Meta}};
use std::{ffi::{OsStr,OsString},io,mem::{size_of,offset_of},os::windows::ffi::{OsStrExt,OsStringExt},path::{Path,PathBuf}};
use windows_sys::{Wdk::{Foundation::OBJECT_ATTRIBUTES,Storage::FileSystem::{NtOpenFile,FILE_OPEN_REPARSE_POINT,FILE_OPEN_NO_RECALL,FILE_SYNCHRONOUS_IO_NONALERT}},Win32::{Foundation::*,Storage::FileSystem::*,System::IO::IO_STATUS_BLOCK}};
const OBJ_CASE_INSENSITIVE:u32=0x40;
const OBJ_DONT_REPARSE:u32=0x1000;
const SHARE:u32=FILE_SHARE_READ|FILE_SHARE_WRITE; // no delete sharing; list handles pin dirs, attribute-only file handles may permit rename
pub struct Native(HANDLE);
impl Drop for Native {fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
pub struct Handle {raw:Native,_ancestors:Vec<Native>,root_name:Option<OsString>}
pub struct WindowsBackend;
#[derive(Debug, Clone)]
pub struct DirRecord {
    pub name: OsString,
    pub attributes: u32,
    pub end_of_file: u64,
    pub allocation: u64,
    pub file_id: u64,
    pub last_write: i64,
}
impl WindowsBackend {
 /// Detailed directory enumeration: one aligned buffer per handle, no path resolution.
 pub fn children_detailed(&self,h:&Handle,visit:&mut dyn FnMut(DirRecord)->io::Result<bool>)->io::Result<()>{
  plain_dir(&h.raw)?;
  let mut buf=vec![0u64;8192];let bytes=buf.len()*8;
  let mut cls=FileIdBothDirectoryRestartInfo;
  loop{
   let ok=unsafe{GetFileInformationByHandleEx(h.raw.0,cls,buf.as_mut_ptr() as *mut _,bytes as u32)};
   if ok==0{
    let e=io::Error::last_os_error();
    if e.raw_os_error()==Some(ERROR_NO_MORE_FILES as i32){return Ok(())}
    return Err(e)
   }
   cls=FileIdBothDirectoryInfo;
   let mut pos=0usize;
   let header=offset_of!(FILE_ID_BOTH_DIR_INFO,FileName);
   loop{
    if pos+size_of::<FILE_ID_BOTH_DIR_INFO>()>bytes{return Err(io::Error::other("directory record header out of bounds"))}
    let info=unsafe{std::ptr::read_unaligned((buf.as_ptr() as *const u8).add(pos) as *const FILE_ID_BOTH_DIR_INFO)};
    let len=info.FileNameLength as usize;
    let bound=if info.NextEntryOffset==0{bytes-pos}else{info.NextEntryOffset as usize};
    if len==0||len%2!=0||bound>bytes-pos||header+len>bound{return Err(io::Error::other("invalid directory record length"))}
    let n=unsafe{std::slice::from_raw_parts((buf.as_ptr() as *const u8).add(pos+header) as *const u16,len/2)};
    if n!=[46]&&n!=[46,46]{
     let rec=DirRecord{
      name:OsString::from_wide(n),
      attributes:info.FileAttributes,
      end_of_file:if info.EndOfFile<0{0}else{info.EndOfFile as u64},
      allocation:if info.AllocationSize<0{0}else{info.AllocationSize as u64},
      file_id:info.FileId as u64,
      last_write:info.LastWriteTime,
     };
     if !visit(rec)?{return Ok(())}
    }
    if info.NextEntryOffset==0{break}
    if bound%8!=0{return Err(io::Error::other("unaligned directory record"))}
    pos+=bound;
   }
  }
 }
 /// Volume serial number reported by FileIdInfo for an already opened handle.
 pub fn volume_serial(&self,h:&Handle)->io::Result<u64>{
  Ok(get::<FILE_ID_INFO>(h.raw.0,FileIdInfo)?.VolumeSerialNumber)
 }
}
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidInput,s)}
fn valid_component(name:&OsStr)->bool{
 let w:Vec<u16>=name.encode_wide().collect();
 !w.is_empty() && w.len()<=32766 && w!=[46] && w!=[46,46] && !w.iter().any(|&c|[0,47,92,58].contains(&c))
}
fn parse(path:&Path)->io::Result<(String,Vec<OsString>)>{
 let w:Vec<u16>=path.as_os_str().encode_wide().collect();
 if w.len()<3 || !((65..=90).contains(&w[0])||(97..=122).contains(&w[0])) || w[1]!=58 || ![92,47].contains(&w[2]){
  return Err(bad("absolute local drive path required; UNC, relative, device and verbatim prefixes rejected"));
 }
 let drive=format!("{}:\\",char::from_u32(w[0] as u32).unwrap().to_ascii_uppercase());
 let mut parts=vec![];
 let tail=&w[3..];
 if !tail.is_empty(){
   let mut slices:Vec<_>=tail.split(|&c|c==92||c==47).collect();
   if slices.last()==Some(&&[][..]){slices.pop();}
   for s in slices{
     let n=OsString::from_wide(s);
     if !valid_component(&n)|| s.last().is_some_and(|c|*c==46||*c==32){return Err(bad("ambiguous or unsafe path component"))}
     parts.push(n);
   }
 }
 Ok((drive,parts))
}
/// Lexically normalized display path (drive letter uppercase, backslash separators) using the same safety rules as open_root.
pub(crate) fn local_display_path(path:&Path)->io::Result<String>{
 let (drive,parts)=parse(path)?;
 let mut s=drive;
 for (i,p) in parts.iter().enumerate(){if i>0{s.push('\\')}s.push_str(&p.to_string_lossy());}
 Ok(s)
}
fn get<T>(h:HANDLE,cls:FILE_INFO_BY_HANDLE_CLASS)->io::Result<T>{
 let mut v: T=unsafe{std::mem::zeroed()};
 if unsafe{GetFileInformationByHandleEx(h,cls,&mut v as *mut _ as *mut _,size_of::<T>() as u32)}==0 {Err(io::Error::last_os_error())}else{Ok(v)}
}
fn legacy(h:HANDLE)->io::Result<BY_HANDLE_FILE_INFORMATION>{
 let mut v=unsafe{std::mem::zeroed()};
 if unsafe{GetFileInformationByHandle(h,&mut v)}==0 {Err(io::Error::last_os_error())}else{Ok(v)}
}
fn tag(h:&Native)->io::Result<FILE_ATTRIBUTE_TAG_INFO>{get(h.0,FileAttributeTagInfo)}
fn relative(parent:&Native,name:&OsStr,access:u32)->io::Result<Native>{
 if !valid_component(name){return Err(bad("child must be single safe name"))}
 let mut w:Vec<u16>=name.encode_wide().collect();
 let u=UNICODE_STRING{Length:(w.len()*2) as u16,MaximumLength:(w.len()*2) as u16,Buffer:w.as_mut_ptr()};
 let oa=OBJECT_ATTRIBUTES{Length:size_of::<OBJECT_ATTRIBUTES>() as u32,RootDirectory:parent.0,ObjectName:&u,
   Attributes:OBJ_CASE_INSENSITIVE|OBJ_DONT_REPARSE,SecurityDescriptor:std::ptr::null(),SecurityQualityOfService:std::ptr::null()};
 let mut ios:IO_STATUS_BLOCK=unsafe{std::mem::zeroed()};
 let mut h=std::ptr::null_mut();
 let status=unsafe{NtOpenFile(&mut h,access|SYNCHRONIZE,&oa,&mut ios,SHARE,
   FILE_OPEN_REPARSE_POINT|FILE_OPEN_NO_RECALL|FILE_SYNCHRONOUS_IO_NONALERT)};
 if status<0{return Err(io::Error::from_raw_os_error(unsafe{RtlNtStatusToDosError(status)} as i32))}
 if h.is_null()||h==INVALID_HANDLE_VALUE{return Err(io::Error::other("invalid handle"))}
 Ok(Native(h))
}
fn plain_dir(h:&Native)->io::Result<()>{
 let a=tag(h)?.FileAttributes;
 if a&FILE_ATTRIBUTE_REPARSE_POINT!=0{return Err(bad("reparse ancestor refused"))}
 if a&FILE_ATTRIBUTE_DIRECTORY==0{return Err(bad("not a directory ancestor"))}
 Ok(())
}
fn same(a:&Native,b:&Native)->io::Result<bool>{
 let x=legacy(a.0)?;let y=legacy(b.0)?;
 Ok(x.dwVolumeSerialNumber==y.dwVolumeSerialNumber&&x.nFileIndexHigh==y.nFileIndexHigh&&x.nFileIndexLow==y.nFileIndexLow)
}
fn open_entry(parent:&Native,name:&OsStr,expected_directory:Option<bool>)->io::Result<Native>{
 // Pin first metadata handle, and reopen directory with listing rights only if plain directory.
 let h=relative(parent,name,FILE_READ_ATTRIBUTES)?;
 let attrs=tag(&h)?.FileAttributes;
 if attrs&FILE_ATTRIBUTE_REPARSE_POINT!=0{return Ok(h)}
 let dir=attrs&FILE_ATTRIBUTE_DIRECTORY!=0;
 if expected_directory.is_some_and(|d|d!=dir){return Err(io::Error::other("entry type changed during enumeration"))}
 if !dir{return Ok(h)}
 let d=relative(parent,name,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|FILE_TRAVERSE)?;
 plain_dir(&d)?;
 if !same(&h,&d)?{return Err(io::Error::other("directory identity changed during open"))}
 Ok(d)
}
fn hex_id(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02X}")).collect()}
impl ScanBackend for WindowsBackend {
 type Handle=Handle;
 fn name(&self)->&'static str{"win32_handle_relative_walk"}
 fn open_root(&self,path:&Path)->io::Result<(PathBuf,Handle)>{
  let (drive,parts)=parse(path)?;
  let d:Vec<u16>=OsStr::new(&drive).encode_wide().chain([0]).collect();
  if ![2,3].contains(&unsafe{GetDriveTypeW(d.as_ptr())}){return Err(bad("only local fixed/removable drives supported"))}
  let absolute=format!(r"\\?\{}",drive);
  let w:Vec<u16>=OsStr::new(&absolute).encode_wide().chain([0]).collect();
  let access=FILE_READ_ATTRIBUTES|FILE_TRAVERSE|if parts.is_empty(){FILE_LIST_DIRECTORY}else{0};
  let h=unsafe{CreateFileW(w.as_ptr(),access,SHARE,std::ptr::null(),OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,std::ptr::null_mut())};
  if h==INVALID_HANDLE_VALUE||h.is_null(){return Err(io::Error::last_os_error())}
  let mut current=Native(h); plain_dir(&current)?;
  let mut ancestors=vec![];let mut normalized=PathBuf::from(drive);
  for (i,part) in parts.iter().enumerate(){
    let next=if i==parts.len()-1{open_entry(&current,part,None)?}else{
      let v=relative(&current,part,FILE_READ_ATTRIBUTES|FILE_TRAVERSE)?;plain_dir(&v)?;v
    };
    normalized.push(part);
    ancestors.push(current);current=next;
  }
  Ok((normalized,Handle{raw:current,_ancestors:ancestors,root_name:parts.last().cloned()}))
 }
 fn validate_root(&self,h:&Handle)->io::Result<()> {
   if let (Some(parent),Some(name))=(h._ancestors.last(),h.root_name.as_ref()) {
     let observed=relative(parent,name,FILE_READ_ATTRIBUTES)?;
     if !same(&h.raw,&observed)?{return Err(io::Error::other("root binding changed after open"))}
   }
   Ok(())
 }
 fn validate_child(&self,parent:&Handle,name:&OsStr,h:&Handle)->io::Result<()> {
   let observed=relative(&parent.raw,name,FILE_READ_ATTRIBUTES)?;
   if !same(&h.raw,&observed)?{return Err(io::Error::other("child binding changed after open"))}
   Ok(())
 }
 fn metadata(&self,h:&Handle)->Meta{
  let mut m=Meta::unknown(Kind::Unknown);
  let a=match tag(&h.raw){Ok(a)=>a,Err(e)=>{m.metadata_errors.push(format!("attribute tag: {e}"));return m}};
  m.attributes=Some(a.FileAttributes);
  m.kind=if a.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT!=0{Kind::Reparse}else if a.FileAttributes&FILE_ATTRIBUTE_DIRECTORY!=0{Kind::Directory}else{Kind::File};
  if m.kind==Kind::Reparse{m.reparse_tag=Some(a.ReparseTag);return m}
  match get::<FILE_ID_INFO>(h.raw.0,FileIdInfo){
   Ok(i)=>m.identity=Some(Identity{volume_serial_hex:format!("{:016X}",i.VolumeSerialNumber),file_id_hex:hex_id(&i.FileId.Identifier)}),
   Err(e)=>m.metadata_errors.push(format!("FileIdInfo: {e}"))
  }
  if let Ok(i)=legacy(h.raw.0){m.legacy_id=Some(format!("{:08X}:{:08X}{:08X}",i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow))}
  if m.kind==Kind::File{
    match get::<FILE_STANDARD_INFO>(h.raw.0,FileStandardInfo){
      Ok(i) if i.EndOfFile>=0&&i.AllocationSize>=0&&i.DeletePending==0&&i.Directory==0=>{
        m.logical_bytes=Some(i.EndOfFile as u64);m.allocation_bytes=Some(i.AllocationSize as u64);m.hard_links=Some(i.NumberOfLinks);
      },Ok(_)=>m.metadata_errors.push("invalid or pending-delete standard info".into()),
      Err(e)=>m.metadata_errors.push(format!("FileStandardInfo: {e}"))
    }
  }
  m
 }
 fn children(&self,h:&Handle,visit:&mut dyn FnMut(Child)->io::Result<bool>)->io::Result<()>{
  self.children_detailed(h,&mut |r|{
   let child=Child{name:r.name,directory:r.attributes&FILE_ATTRIBUTE_DIRECTORY!=0,reparse:r.attributes&FILE_ATTRIBUTE_REPARSE_POINT!=0,listed_file_ref:if r.file_id==0{None}else{Some(r.file_id)}};
   visit(child)
  })
 }
 fn open_child(&self,parent:&Handle,name:&OsStr,directory:bool,listed_file_ref:Option<u64>)->io::Result<Handle>{
  let raw=open_entry(&parent.raw,name,Some(directory))?;
  if let Some(expected)=listed_file_ref{
    let i=legacy(raw.0)?;
    let actual=((i.nFileIndexHigh as u64)<<32)|i.nFileIndexLow as u64;
    if actual!=expected{return Err(io::Error::other("enumerated file identity changed before open"))}
  }
  Ok(Handle{raw,_ancestors:vec![],root_name:None})
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test] fn unsafe_roots_rejected(){for p in [r"C:\a\..\b",r"C:\a:stream",r"\\server\share",r"\\?\C:\x",r"\\.\C:",r"C:relative",r"C:\a.\x"]{assert!(parse(Path::new(p)).is_err(),"{p}")}}
 #[test] fn safe_path_preserves_components(){let (_,p)=parse(Path::new(r"E:\中文\space name")).unwrap();assert_eq!(p.len(),2)}
 #[test] fn child_component_rejects_escapes(){for n in ["..",".","a/b","a\\b","a:stream"]{assert!(!valid_component(OsStr::new(n)))}}
}#[cfg(test)]
mod controlled_windows_tests {
 use super::*;
 use windows_sys::Win32::{Security::{ImpersonateAnonymousToken,RevertToSelf},System::Threading::GetCurrentThread};
 fn fixture()->PathBuf {Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox/P1-R1-fixture/scan")}
 #[test]
 fn real_missing_path() {
   let e=WindowsBackend.open_root(&fixture().join("__ARK_NONEXISTENT_P1_R1__")).err().expect("missing path opened");
   println!("real missing: {e:?}");assert_eq!(e.kind(),io::ErrorKind::NotFound);
 }
 #[test]
 fn enumerated_identity_mismatch_is_rejected() {
   let (_,parent)=WindowsBackend.open_root(&fixture().join("a")).unwrap();
   let file=OsStr::new("shared.bin");let h=WindowsBackend.open_child(&parent,file,false,None).unwrap();
   let i=legacy(h.raw.0).unwrap();let actual=((i.nFileIndexHigh as u64)<<32)|i.nFileIndexLow as u64;
   let err=WindowsBackend.open_child(&parent,file,false,Some(actual^1)).err().expect("mismatched id accepted");
   println!("real handle + injected stale enumeration ID: {err}");assert!(err.to_string().contains("identity changed"));
 }
 #[test]
 fn competing_delete_access_is_denied_while_pinned() {
   // Request a handle only; never invoke a rename, disposition or delete API.
   let (_,parent)=WindowsBackend.open_root(&fixture()).unwrap();let n=OsStr::new("竞争测试");
   let before=relative(&parent.raw,n,0x00010000).expect("control DELETE-access handle unavailable");drop(before);
   let pinned=WindowsBackend.open_child(&parent,n,true,None).unwrap();
   let error=relative(&parent.raw,n,0x00010000).err().expect("competing DELETE access accepted while pinned");
   println!("real competing handle: os_code={:?}; {error}",error.raw_os_error());assert_eq!(error.raw_os_error(),Some(32));drop(pinned);
 }
 #[test]
 fn real_restricted_token_denial() {
   // Thread-local test token only; no ACL or security policy changes.
   let (_,parent)=WindowsBackend.open_root(&fixture().join("a")).unwrap();
   let name=OsStr::new("shared.bin");drop(relative(&parent.raw,name,FILE_READ_ATTRIBUTES).unwrap());
   unsafe {
     assert_ne!(ImpersonateAnonymousToken(GetCurrentThread()),0,"ImpersonateAnonymousToken: {}",io::Error::last_os_error());
     let attempted=relative(&parent.raw,name,FILE_READ_ATTRIBUTES);
     if RevertToSelf()==0 {std::process::abort()}
     let error=attempted.err().expect("restricted token unexpectedly opened file");
     println!("real restricted token access: os_code={:?}; {error}",error.raw_os_error());assert_eq!(error.kind(),io::ErrorKind::PermissionDenied);
   }
 }
}
#[cfg(test)]
mod actual_replacement_test {
 use super::*;
 use std::{fs::{self,OpenOptions},io::Write,time::{SystemTime,UNIX_EPOCH}};
 #[test]
 fn real_replacement_between_listing_and_open() {
   // Only new synthetic test files, retained intact under the dedicated fixture tree.
   let root=Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox/P1-R1-fixture");
   let mut check=Some(root.as_path());
   while let Some(p)=check {
     assert_eq!(fs::symlink_metadata(p).unwrap().file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT,0);
     check=p.parent();
   }
   let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
   let dir=root.join(format!("race-probe-{}-{nonce}",std::process::id()));
   fs::create_dir(&dir).unwrap();
   let current=dir.join("current.bin");let candidate=dir.join("candidate.bin");let saved=dir.join("retained-original.bin");
   for (p,data) in [(&current,b"original".as_slice()),(&candidate,b"replacement".as_slice())] {
     let mut f=OpenOptions::new().write(true).create_new(true).open(p).unwrap();f.write_all(data).unwrap();
   }
   let (_,parent)=WindowsBackend.open_root(&dir).unwrap();
   let mut old=None;
   WindowsBackend.children(&parent,&mut |c|{if c.name=="current.bin"{old=c.listed_file_ref;}Ok(true)}).unwrap();
   let old=old.expect("enumerated identity missing");
   let pinned=WindowsBackend.open_child(&parent,OsStr::new("current.bin"),false,Some(old)).unwrap();
   let root_handle=WindowsBackend.open_root(&current).unwrap().1;
   let p1=current.clone();let p2=saved.clone();let p3=candidate.clone();
   let changed=std::thread::spawn(move||{
     assert!(!p2.exists());fs::rename(&p1,&p2)?;
     assert!(!p1.exists());fs::rename(p3,p1)
   }).join().unwrap();
   match changed {
     Ok(())=>{
       // FILE_READ_ATTRIBUTES alone does not prevent rename on this host.
       let e=WindowsBackend.validate_child(&parent,OsStr::new("current.bin"),&pinned).expect_err("stale open handle was accepted");
       let r=WindowsBackend.validate_root(&root_handle).expect_err("stale root binding was accepted");
       println!("actual replacement while metadata handles open: {e}; {r}");
       drop(pinned);drop(root_handle);
     }
     Err(e)=>{
       assert_eq!(e.raw_os_error(),Some(32));assert!(!saved.exists());
       println!("host prevented replacement while metadata handles open: {e}");
       drop(pinned);drop(root_handle);
       let p1=current.clone();let p2=saved.clone();let p3=candidate.clone();
       std::thread::spawn(move||{fs::rename(&p1,&p2).unwrap();fs::rename(p3,p1).unwrap();}).join().unwrap();
     }
   }
   let e=WindowsBackend.open_child(&parent,OsStr::new("current.bin"),false,Some(old)).err().expect("stale listed ID accepted");
   assert!(e.to_string().contains("identity changed"));
   let fresh=WindowsBackend.open_child(&parent,OsStr::new("current.bin"),false,None).unwrap();
   let i=legacy(fresh.raw.0).unwrap();let actual=((i.nFileIndexHigh as u64)<<32)|i.nFileIndexLow as u64;
   assert_ne!(actual,old);assert_eq!(fs::read(&saved).unwrap(),b"original");assert_eq!(fs::read(&current).unwrap(),b"replacement");
   println!("real replacement refused: old={old:016X} observed={actual:016X}; retained={}",dir.display());
 }
 use std::os::windows::fs::MetadataExt;
}
