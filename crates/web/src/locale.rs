//! Browser-scoped language preference. A language change reloads the same
//! route so mounted views, accessible labels and document language agree.
const KEY:&str="connect-hub-language";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Language { Russian, English }
impl Language {
    pub fn parse(value:Option<&str>)->Self{if value==Some("en"){Self::English}else{Self::Russian}}
    pub fn id(self)->&'static str{match self{Self::Russian=>"ru",Self::English=>"en"}}
    pub fn load()->Self{Self::parse(read(KEY).as_deref())}
    pub fn store(self)->bool{write(KEY,self.id())}
}
pub(crate) fn read(key:&str)->Option<String>{
    web_sys::window()?.local_storage().ok()??.get_item(key).ok()?
}
pub(crate) fn write(key:&str,value:&str)->bool{
    web_sys::window().and_then(|w|w.local_storage().ok().flatten()).is_some_and(|s|s.set_item(key,value).is_ok())
}
pub(crate) fn tr(ru:&'static str,en:&'static str)->&'static str{
    if Language::load()==Language::English{en}else{ru}
}
#[cfg(test)] mod tests{
    use super::*;
    #[test]fn persisted_language_is_bounded(){assert_eq!(Language::parse(Some("en")),Language::English);assert_eq!(Language::parse(Some("ru")),Language::Russian);assert_eq!(Language::parse(Some("unknown")),Language::Russian);}
}
