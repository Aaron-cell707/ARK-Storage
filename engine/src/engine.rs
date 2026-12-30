// P0 RawNode/aggregate semantics adapted to a flat report with explicit unknowns.
use crate::{backend::ScanBackend,model::*};
use std::{collections::{BTreeMap,HashMap},io,os::windows::ffi::OsStrExt,path::Path,sync::atomic::{AtomicBool,Ordering},time::Instant};
#[derive(Clone,Copy)]
pub struct Limits{pub max_entries:usize,pub max_depth:usize,pub top:usize}
impl Default for Limits{fn default()->Self{Self{max_entries:100_000,max_depth:128,top:20}}}
pub struct Progress{pub entries:usize,pub errors:usize}
#[derive(Default)]
struct Acc{
 entries:Vec<Entry>,errors:Vec<Issue>,skip:u64,unknown:u64,paths:PathTotals,
 identities:HashMap<Identity,(Option<u64>,Option<u64>,bool)>,types:BTreeMap<String,PathTotals>,
 cancelled:bool,limited:bool
}
fn issue(a:&mut Acc,p:&Path,stage:&str,e:io::Error){
 a.errors.push(Issue{path:p.to_string_lossy().into_owned(),stage:stage.into(),kind:format!("{:?}",e.kind()),os_code:e.raw_os_error(),message:e.to_string()})
}
fn add(a:&mut Acc,p:&Path,parent:Option<usize>,m:Meta,skip:bool,error:Option<String>)->usize{
 let idx=a.entries.len();
 if m.kind==Kind::File{
  a.paths.add_file(&m);
  let ext=p.extension().map(|x|x.to_string_lossy().to_lowercase()).filter(|x|!x.is_empty()).unwrap_or_else(||"(none)".into());
  a.types.entry(ext).or_default().add_file(&m);
  if let Some(id)=m.identity.clone(){
   let cur=(m.logical_bytes,m.allocation_bytes,false);
   let v=a.identities.entry(id).or_insert(cur);
   if (v.0,v.1)!=(cur.0,cur.1){v.2=true}
  }
 }else if m.kind==Kind::Unknown{a.unknown+=1}
 if skip{a.skip+=1}
 a.entries.push(Entry{path:p.to_string_lossy().into_owned(),path_utf16:p.as_os_str().encode_wide().collect(),parent,metadata:m,skipped:skip,error});
 idx
}
fn should_continue(a:&mut Acc,c:&AtomicBool,lim:Limits)->bool{
 if c.load(Ordering::Relaxed){a.cancelled=true;return false}
 if a.entries.len()>=lim.max_entries{a.limited=true;return false}
 true
}
fn visit<B:ScanBackend>(b:&B,h:&B::Handle,p:&Path,parent:Option<usize>,binding:Option<(&B::Handle,&std::ffi::OsStr)>,depth:usize,a:&mut Acc,c:&AtomicBool,lim:Limits,progress:&mut dyn FnMut(Progress)){
 if !should_continue(a,c,lim){return}
 let m=b.metadata(h);
 // Re-open name relative to its already pinned parent after metadata; fail closed on replacement.
 let check=match binding{Some((parent,name))=>b.validate_child(parent,name,h),None=>b.validate_root(h)};
 if let Err(e)=check{
   let detail=e.to_string();issue(a,p,"binding_changed",e);
   let kind=if m.kind==Kind::File{Kind::File}else{Kind::Unknown};
   add(a,p,parent,Meta::unknown(kind),false,Some(detail));
   progress(Progress{entries:a.entries.len(),errors:a.errors.len()});return
 }
 for e in &m.metadata_errors{issue(a,p,"metadata",io::Error::other(e.clone()))}
 let kind=m.kind;
 let idx=add(a,p,parent,m,kind==Kind::Reparse,None);
 progress(Progress{entries:a.entries.len(),errors:a.errors.len()});
 if c.load(Ordering::Relaxed){a.cancelled=true;return}
 if kind!=Kind::Directory{return}
 if depth>=lim.max_depth{a.limited=true;issue(a,p,"depth_limit",io::Error::other("maximum depth reached"));return}
 let res=b.children(h,&mut |ch|{
   if !should_continue(a,c,lim){return Ok(false)}
   let path=p.join(&ch.name);
   if ch.reparse{
     // Query only the reparse object. Never enumerate it, even if concurrently replaced.
     let mut m=match b.open_child(h,&ch.name,ch.directory,ch.listed_file_ref){
       Ok(x)=>{let m=b.metadata(&x);match b.validate_child(h,&ch.name,&x){Ok(())=>m,Err(e)=>{issue(a,&path,"binding_changed",e);Meta::unknown(Kind::Reparse)}}},
       Err(e)=>{issue(a,&path,"reparse_metadata",e);Meta::unknown(Kind::Reparse)}
     };
     if m.kind!=Kind::Reparse{issue(a,&path,"reparse_changed",io::Error::other("reparse listing changed; skipped"));m=Meta::unknown(Kind::Reparse)}
     add(a,&path,Some(idx),m,true,None); progress(Progress{entries:a.entries.len(),errors:a.errors.len()});
   }else{
     match b.open_child(h,&ch.name,ch.directory,ch.listed_file_ref){
       Ok(x)=>visit(b,&x,&path,Some(idx),Some((h,&ch.name)),depth+1,a,c,lim,progress),
       Err(e)=>{let detail=e.to_string();issue(a,&path,"open_child",e);add(a,&path,Some(idx),Meta::unknown(if ch.directory{Kind::Directory}else{Kind::File}),false,Some(detail));progress(Progress{entries:a.entries.len(),errors:a.errors.len()});}
     }
   }
   Ok(should_continue(a,c,lim))
 });
 if let Err(e)=res{issue(a,p,"enumerate",e)}
}
pub fn scan<B:ScanBackend>(backend:&B,root:&Path,limits:Limits,cancel:&AtomicBool,mut progress:impl FnMut(Progress))->Report{
 let start=Instant::now();let mut a=Acc::default();let mut failed=false;
 let mut display=root.to_string_lossy().into_owned();
 if cancel.load(Ordering::Relaxed){a.cancelled=true}
 else{
  match backend.open_root(root){
   Ok((p,h))=>{display=p.to_string_lossy().into_owned();visit(backend,&h,&p,None,None,0,&mut a,cancel,limits,&mut progress)},
   Err(e)=>{issue(&mut a,root,"open_root",e);failed=true}
  }
 }
 if a.limited{issue(&mut a,root,"limit",io::Error::other("scan bound reached; coverage partial"))}
 let mut unique=UniqueTotals{unknown_identity_paths:a.paths.unknown_identity_paths,..Default::default()};
 for (_,v) in &a.identities{
  unique.known_unique_files+=1;
  if v.2{unique.inconsistent_identity_count+=1;unique.unknown_unique_logical_files+=1;unique.unknown_unique_allocation_files+=1;continue}
  match v.0{Some(n)=>unique.known_unique_logical_bytes=unique.known_unique_logical_bytes.saturating_add(n as u128),None=>unique.unknown_unique_logical_files+=1}
  match v.1{Some(n)=>unique.known_unique_allocation_bytes=unique.known_unique_allocation_bytes.saturating_add(n as u128),None=>unique.unknown_unique_allocation_files+=1}
 }
 if unique.inconsistent_identity_count>0{issue(&mut a,root,"identity_consistency",io::Error::other("same identity reported changing metadata"))}
 // Exact path-attribution roll-up (upstream aggregate semantics), not physical attribution.
 let mut totals=vec![PathTotals::default();a.entries.len()];let mut dirs=vec![];
 for i in (0..a.entries.len()).rev(){
   let e=&a.entries[i];if e.metadata.kind==Kind::File{totals[i].add_file(&e.metadata)}
   if e.metadata.kind==Kind::Directory{dirs.push(DirectoryRank{path:e.path.clone(),path_totals:totals[i].clone()})}
   if let Some(p)=e.parent{let child=totals[i].clone();totals[p].merge(&child)}
 }
 dirs.sort_by(|a,b|b.path_totals.known_logical_bytes.cmp(&a.path_totals.known_logical_bytes).then(a.path.cmp(&b.path)));dirs.truncate(limits.top);
 let status=if failed{Status::Failed}else if a.cancelled||cancel.load(Ordering::Relaxed){Status::Cancelled}else if a.errors.is_empty()&&a.unknown==0&&a.paths.unknown_identity_paths==0&&a.paths.unknown_logical_paths==0&&a.paths.unknown_allocation_paths==0{Status::Complete}else{Status::Partial};
 Report{schema_version:1,backend:backend.name().into(),status,root:display,elapsed_ms:start.elapsed().as_millis() as u64,
  entries:a.entries,errors:a.errors,skipped_reparse:a.skip,unknown_kind_paths:a.unknown,paths:a.paths,unique,directories:dirs,file_types:a.types,complete_coverage:status==Status::Complete,
  notes:vec!["Known sums exclude unknown fields; zero known sum is not proof of zero actual bytes.".into(),"Directory and type path totals count each occurrence; overlapping subtrees and shared hard links are NOT additive physical allocation. Global unique is deduplicated by volume + 128-bit file ID.".into(),"Reparse objects are excluded from target traversal. No claim of reclaimable space or atomic snapshot.".into()]}
}
#[cfg(test)]
mod tests {
 use super::*;
 use crate::backend::Child;
 use std::{ffi::{OsStr,OsString},path::PathBuf};
 struct Injected { conflict:bool, binding_changed:bool }
 impl ScanBackend for Injected {
  type Handle=u8;
  fn name(&self)->&'static str{"injection"}
  fn open_root(&self,p:&Path)->io::Result<(PathBuf,u8)>{Ok((p.to_path_buf(),0))}
  fn validate_root(&self,_:&u8)->io::Result<()>{Ok(())}
  fn validate_child(&self,_:&u8,n:&OsStr,_:&u8)->io::Result<()>{if self.binding_changed&&n=="first"{Err(io::Error::other("injected stale binding"))}else{Ok(())}}
  fn metadata(&self,h:&u8)->Meta{
   let mut m=Meta::unknown(if *h==0{Kind::Directory}else{Kind::File});
   if *h!=0 {m.identity=Some(Identity{volume_serial_hex:"V".into(),file_id_hex:"I".into()});m.logical_bytes=Some(if *h==1{10}else{20});m.allocation_bytes=Some(4096);}
   m
  }
  fn children(&self,_:&u8,v:&mut dyn FnMut(Child)->io::Result<bool>)->io::Result<()>{
   for n in ["first","second"] {if !v(Child{name:OsString::from(n),directory:false,reparse:false,listed_file_ref:None})?{break}}
   Ok(())
  }
  fn open_child(&self,_:&u8,n:&OsStr,_:bool,_:Option<u64>)->io::Result<u8>{
   if n=="first"{Ok(1)}else if self.conflict{Ok(2)}else{Err(io::Error::from_raw_os_error(5))}
  }
 }
 #[test] fn injected_permission_denied_records_unknown(){
  let r=scan(&Injected{conflict:false,binding_changed:false},Path::new("X:\\fixture"),Limits::default(),&AtomicBool::new(false),|_|{});
  assert_eq!(r.status,Status::Partial);assert_eq!(r.paths.unknown_logical_paths,1);assert_eq!(r.paths.unknown_allocation_paths,1);assert_eq!(r.paths.unknown_identity_paths,1);assert_eq!(r.errors[0].os_code,Some(5));assert!(r.entries[2].metadata.logical_bytes.is_none());
 }
 #[test] fn injected_same_identity_changed_metadata(){
  let r=scan(&Injected{conflict:true,binding_changed:false},Path::new("X:\\fixture"),Limits::default(),&AtomicBool::new(false),|_|{});
  assert_eq!(r.status,Status::Partial);assert_eq!(r.unique.inconsistent_identity_count,1);assert_eq!(r.unique.known_unique_logical_bytes,0);assert_eq!(r.unique.unknown_unique_logical_files,1);
 }
 #[test] fn injected_binding_failure_excludes_capacity(){
  let r=scan(&Injected{conflict:true,binding_changed:true},Path::new(r"X:\fixture"),Limits::default(),&AtomicBool::new(false),|_|{});
  assert_eq!(r.status,Status::Partial);assert_eq!(r.errors[0].stage,"binding_changed");assert_eq!(r.paths.unknown_logical_paths,1);assert_eq!(r.paths.known_logical_bytes,20);assert!(r.entries[1].metadata.identity.is_none());
 }
 #[test] fn precancel_never_opens_root(){
  let r=scan(&Injected{conflict:false,binding_changed:false},Path::new("X:\\fixture"),Limits::default(),&AtomicBool::new(true),|_|panic!("cancelled scan reported progress"));
  assert_eq!(r.status,Status::Cancelled);assert!(r.entries.is_empty());
 }
}
