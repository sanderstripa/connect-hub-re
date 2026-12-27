use leptos::prelude::*;
const KEY:&str="connect-hub-palette";

/// The same palette identifiers and swatches used by the accepted 1.3.0
/// settings design. The default restores the original Connect Hub dark and light visual style.
pub(crate) const PALETTES:[(&str,&str,&str,&str);31]=[
    ("concept-3","Connect Hub","","#D8FA59"),
    ("pantone-2027-14-4812","Aqua Splash","2027 · 14-4812","#85CED1"),
    ("pantone-2026-11-4201","Cloud Dancer","2026 · 11-4201","#F0EEE9"),
    ("pantone-2025-17-1230","Mocha Mousse","2025 · 17-1230","#A47864"),
    ("pantone-2024-13-1023","Peach Fuzz","2024 · 13-1023","#FFBE98"),
    ("pantone-2023-18-1750","Viva Magenta","2023 · 18-1750","#BB2649"),
    ("pantone-2022-17-3938","Very Peri","2022 · 17-3938","#6667AB"),
    ("pantone-2021-13-0647","Illuminating","2021 · 13-0647","#F5DF4D"),
    ("pantone-2021-17-5104","Ultimate Gray","2021 · 17-5104","#939597"),
    ("pantone-2020-19-4052","Classic Blue","2020 · 19-4052","#0F4C81"),
    ("pantone-2019-16-1546","Living Coral","2019 · 16-1546","#FF6F61"),
    ("pantone-2018-18-3838","Ultra Violet","2018 · 18-3838","#5F4B8B"),
    ("pantone-2017-15-0343","Greenery","2017 · 15-0343","#88B04B"),
    ("pantone-2016-13-1520","Rose Quartz","2016 · 13-1520","#F7CACA"),
    ("pantone-2016-15-3919","Serenity","2016 · 15-3919","#93A9D1"),
    ("pantone-2015-18-1438","Marsala","2015 · 18-1438","#964F4C"),
    ("pantone-2014-18-3224","Radiant Orchid","2014 · 18-3224","#AD5E99"),
    ("pantone-2013-17-5641","Emerald","2013 · 17-5641","#009473"),
    ("pantone-2012-17-1463","Tangerine Tango","2012 · 17-1463","#DD4124"),
    ("pantone-2011-18-2120","Honeysuckle","2011 · 18-2120","#D94F70"),
    ("pantone-2010-15-5519","Turquoise","2010 · 15-5519","#45B5AA"),
    ("pantone-2009-14-0848","Mimosa","2009 · 14-0848","#F0C05A"),
    ("pantone-2008-18-3943","Blue Iris","2008 · 18-3943","#5A5B9F"),
    ("pantone-2007-19-1557","Chili Pepper","2007 · 19-1557","#9B1B30"),
    ("pantone-2006-13-1106","Sand Dollar","2006 · 13-1106","#DECDBE"),
    ("pantone-2005-15-5217","Blue Turquoise","2005 · 15-5217","#53B0AE"),
    ("pantone-2004-17-1456","Tigerlily","2004 · 17-1456","#E2583E"),
    ("pantone-2003-14-4811","Aqua Sky","2003 · 14-4811","#7BC4C4"),
    ("pantone-2002-19-1664","True Red","2002 · 19-1664","#BF1932"),
    ("pantone-2001-17-2031","Fuchsia Rose","2001 · 17-2031","#C74375"),
    ("pantone-2000-15-4020","Cerulean","2000 · 15-4020","#9BB7D4"),
];

#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) struct Palette(usize);
impl Palette{
    fn parse(value:Option<&str>)->Self{
        Self(value.and_then(|id|PALETTES.iter().position(|p|p.0==id)).unwrap_or(0))
    }
    pub fn load()->Self{
        let value=web_sys::window().and_then(|w|w.local_storage().ok().flatten())
            .and_then(|s|s.get_item(KEY).ok().flatten());
        Self::parse(value.as_deref())
    }
    fn store(self)->bool{
        web_sys::window().and_then(|w|w.local_storage().ok().flatten()).is_some_and(|s|s.set_item(KEY,PALETTES[self.0].0).is_ok())
    }
    pub fn id(self)->&'static str{PALETTES[self.0].0}
    pub fn style(self,dark:bool)->String{
        if self.0==0{return String::new();}
        let color=rgb(PALETTES[self.0].3);
        let (bg,surface,line,fg,muted,selected,button_fg,toward)=if dark{
            ("#0b0c0e","#141518","#2d2f34","#f1f2f4","#9ca1aa","#25262a","#141518","#ffffff")
        }else{
            ("#dcdee4","#f3f3f6","#d5d7dd","#17181b","#565a64","#edeef2","#ffffff","#000000")
        };
        let bg=mix(rgb(bg),color,0.10);let surface=mix(rgb(surface),color,0.06);
        let selected=mix(rgb(selected),color,0.16);let line=mix(rgb(line),color,0.19);
        let button_fg=rgb(button_fg);let mut accent=color;
        for i in 0..=20 {
            accent=mix(color,rgb(toward),i as f64/20.0);
            if [bg,surface,selected,button_fg].into_iter().all(|other|contrast(accent,other)>=4.5){break;}
        }
        format!("--bg:{};--surface:{};--line:{};--fg:{};--muted:{};--selected:{};--blue:{};--button-fg:{}",
            hex(bg),hex(surface),hex(line),fg,muted,hex(selected),hex(accent),hex(button_fg))
    }
}
type Rgb=[u8;3];
fn rgb(value:&str)->Rgb{
    [1,3,5].map(|i|u8::from_str_radix(&value[i..i+2],16).expect("fixed palette hex"))
}
fn hex(value:Rgb)->String{format!("#{:02x}{:02x}{:02x}",value[0],value[1],value[2])}
fn mix(from:Rgb,to:Rgb,amount:f64)->Rgb{
    std::array::from_fn(|i|(from[i] as f64+(to[i] as f64-from[i] as f64)*amount).round() as u8)
}
fn luminance(rgb:Rgb)->f64{
    rgb.into_iter().zip([0.2126,0.7152,0.0722]).map(|(c,w)|{
        let x=c as f64/255.0;w*if x<=0.04045{x/12.92}else{((x+0.055)/1.055).powf(2.4)}
    }).sum()
}
fn contrast(a:Rgb,b:Rgb)->f64{
    let (a,b)=(luminance(a),luminance(b));(a.max(b)+0.05)/(a.min(b)+0.05)
}

#[component]
pub(crate) fn PaletteChoices(palette:RwSignal<Palette>)->impl IntoView{
    let failed=RwSignal::new(false);
    view!{
        <section class="card status" aria-labelledby="color-theme-heading">
            <h2 id="color-theme-heading">{crate::locale::tr("Цветовая тема","Color theme")}</h2>
            <p class="muted">{crate::locale::tr("Цвет сохраняется в этом браузере и применяется во всех разделах.","The color is saved in this browser and applied to every section.")}</p>
            <div class="palette-grid" role="group" aria-labelledby="color-theme-heading">
                {PALETTES.into_iter().enumerate().map(|(index,(id,name,sub,color))|view!{
                    <button type="button" class="palette-choice" data-palette-choice=id
                        aria-pressed=move||(palette.get()==Palette(index)).to_string()
                        class:selected=move||palette.get()==Palette(index)
                        on:click=move|_|{let selected=Palette(index);palette.set(selected);failed.set(!selected.store());}>
                        <span class="palette-swatch" style=move||format!("background:{}",color) aria-hidden="true"></span>
                        <span><strong>{name}</strong><small>{sub}</small></span>
                    </button>
                }).collect_view()}
            </div>
            <p class="error" role="status">{move||if failed.get(){crate::locale::tr("Тема применена, но браузер не сохранил выбор.","The preference was applied but could not be saved.")}else{""}}</p>
        </section>
    }
}
