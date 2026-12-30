use crate::model::Meta;
use std::{ffi::{OsStr,OsString},io,path::{Path,PathBuf}};
#[derive(Debug,Clone)]
pub struct Child {pub name:OsString,pub directory:bool,pub reparse:bool,pub listed_file_ref:Option<u64>}
pub trait ScanBackend {
    type Handle;
    fn name(&self)->&'static str;
    fn open_root(&self,path:&Path)->io::Result<(PathBuf,Self::Handle)>;
    fn metadata(&self,h:&Self::Handle)->Meta;
    fn validate_root(&self,h:&Self::Handle)->io::Result<()>;
    fn validate_child(&self,parent:&Self::Handle,name:&OsStr,h:&Self::Handle)->io::Result<()>;
    fn children(&self,h:&Self::Handle,visit:&mut dyn FnMut(Child)->io::Result<bool>)->io::Result<()>;
    fn open_child(&self,parent:&Self::Handle,name:&OsStr,directory:bool,listed_file_ref:Option<u64>)->io::Result<Self::Handle>;
}