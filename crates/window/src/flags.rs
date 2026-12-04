use crate::assets::Icon;
use crate::tokens::{self, Tokens};
use gpui::{AnyElement, SMOOTH_SVG_SCALE_FACTOR, div, img, prelude::*, px};
use sniffer_engine::location::Country;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[cfg(test)]
mod tests;

const WIDE_DOTS: f32 = 16.0;
const TALL_DOTS: f32 = 12.0;
const FOLDER: &str = "flags/";
const DRAWN_SIZE: &str = "width=\"16\" height=\"12\"";
const FLAGS: [(&str, &[u8]); 250] = [
    ("AD", include_bytes!("../assets/flags/ad.svg")),
    ("AE", include_bytes!("../assets/flags/ae.svg")),
    ("AF", include_bytes!("../assets/flags/af.svg")),
    ("AG", include_bytes!("../assets/flags/ag.svg")),
    ("AI", include_bytes!("../assets/flags/ai.svg")),
    ("AL", include_bytes!("../assets/flags/al.svg")),
    ("AM", include_bytes!("../assets/flags/am.svg")),
    ("AO", include_bytes!("../assets/flags/ao.svg")),
    ("AQ", include_bytes!("../assets/flags/aq.svg")),
    ("AR", include_bytes!("../assets/flags/ar.svg")),
    ("AS", include_bytes!("../assets/flags/as.svg")),
    ("AT", include_bytes!("../assets/flags/at.svg")),
    ("AU", include_bytes!("../assets/flags/au.svg")),
    ("AW", include_bytes!("../assets/flags/aw.svg")),
    ("AX", include_bytes!("../assets/flags/ax.svg")),
    ("AZ", include_bytes!("../assets/flags/az.svg")),
    ("BA", include_bytes!("../assets/flags/ba.svg")),
    ("BB", include_bytes!("../assets/flags/bb.svg")),
    ("BD", include_bytes!("../assets/flags/bd.svg")),
    ("BE", include_bytes!("../assets/flags/be.svg")),
    ("BF", include_bytes!("../assets/flags/bf.svg")),
    ("BG", include_bytes!("../assets/flags/bg.svg")),
    ("BH", include_bytes!("../assets/flags/bh.svg")),
    ("BI", include_bytes!("../assets/flags/bi.svg")),
    ("BJ", include_bytes!("../assets/flags/bj.svg")),
    ("BL", include_bytes!("../assets/flags/bl.svg")),
    ("BM", include_bytes!("../assets/flags/bm.svg")),
    ("BN", include_bytes!("../assets/flags/bn.svg")),
    ("BO", include_bytes!("../assets/flags/bo.svg")),
    ("BQ", include_bytes!("../assets/flags/bq.svg")),
    ("BR", include_bytes!("../assets/flags/br.svg")),
    ("BS", include_bytes!("../assets/flags/bs.svg")),
    ("BT", include_bytes!("../assets/flags/bt.svg")),
    ("BV", include_bytes!("../assets/flags/bv.svg")),
    ("BW", include_bytes!("../assets/flags/bw.svg")),
    ("BY", include_bytes!("../assets/flags/by.svg")),
    ("BZ", include_bytes!("../assets/flags/bz.svg")),
    ("CA", include_bytes!("../assets/flags/ca.svg")),
    ("CC", include_bytes!("../assets/flags/cc.svg")),
    ("CD", include_bytes!("../assets/flags/cd.svg")),
    ("CF", include_bytes!("../assets/flags/cf.svg")),
    ("CG", include_bytes!("../assets/flags/cg.svg")),
    ("CH", include_bytes!("../assets/flags/ch.svg")),
    ("CI", include_bytes!("../assets/flags/ci.svg")),
    ("CK", include_bytes!("../assets/flags/ck.svg")),
    ("CL", include_bytes!("../assets/flags/cl.svg")),
    ("CM", include_bytes!("../assets/flags/cm.svg")),
    ("CN", include_bytes!("../assets/flags/cn.svg")),
    ("CO", include_bytes!("../assets/flags/co.svg")),
    ("CR", include_bytes!("../assets/flags/cr.svg")),
    ("CU", include_bytes!("../assets/flags/cu.svg")),
    ("CV", include_bytes!("../assets/flags/cv.svg")),
    ("CW", include_bytes!("../assets/flags/cw.svg")),
    ("CX", include_bytes!("../assets/flags/cx.svg")),
    ("CY", include_bytes!("../assets/flags/cy.svg")),
    ("CZ", include_bytes!("../assets/flags/cz.svg")),
    ("DE", include_bytes!("../assets/flags/de.svg")),
    ("DJ", include_bytes!("../assets/flags/dj.svg")),
    ("DK", include_bytes!("../assets/flags/dk.svg")),
    ("DM", include_bytes!("../assets/flags/dm.svg")),
    ("DO", include_bytes!("../assets/flags/do.svg")),
    ("DZ", include_bytes!("../assets/flags/dz.svg")),
    ("EC", include_bytes!("../assets/flags/ec.svg")),
    ("EE", include_bytes!("../assets/flags/ee.svg")),
    ("EG", include_bytes!("../assets/flags/eg.svg")),
    ("EH", include_bytes!("../assets/flags/eh.svg")),
    ("ER", include_bytes!("../assets/flags/er.svg")),
    ("ES", include_bytes!("../assets/flags/es.svg")),
    ("ET", include_bytes!("../assets/flags/et.svg")),
    ("FI", include_bytes!("../assets/flags/fi.svg")),
    ("FJ", include_bytes!("../assets/flags/fj.svg")),
    ("FK", include_bytes!("../assets/flags/fk.svg")),
    ("FM", include_bytes!("../assets/flags/fm.svg")),
    ("FO", include_bytes!("../assets/flags/fo.svg")),
    ("FR", include_bytes!("../assets/flags/fr.svg")),
    ("GA", include_bytes!("../assets/flags/ga.svg")),
    ("GB", include_bytes!("../assets/flags/gb.svg")),
    ("GD", include_bytes!("../assets/flags/gd.svg")),
    ("GE", include_bytes!("../assets/flags/ge.svg")),
    ("GF", include_bytes!("../assets/flags/gf.svg")),
    ("GG", include_bytes!("../assets/flags/gg.svg")),
    ("GH", include_bytes!("../assets/flags/gh.svg")),
    ("GI", include_bytes!("../assets/flags/gi.svg")),
    ("GL", include_bytes!("../assets/flags/gl.svg")),
    ("GM", include_bytes!("../assets/flags/gm.svg")),
    ("GN", include_bytes!("../assets/flags/gn.svg")),
    ("GP", include_bytes!("../assets/flags/gp.svg")),
    ("GQ", include_bytes!("../assets/flags/gq.svg")),
    ("GR", include_bytes!("../assets/flags/gr.svg")),
    ("GS", include_bytes!("../assets/flags/gs.svg")),
    ("GT", include_bytes!("../assets/flags/gt.svg")),
    ("GU", include_bytes!("../assets/flags/gu.svg")),
    ("GW", include_bytes!("../assets/flags/gw.svg")),
    ("GY", include_bytes!("../assets/flags/gy.svg")),
    ("HK", include_bytes!("../assets/flags/hk.svg")),
    ("HM", include_bytes!("../assets/flags/hm.svg")),
    ("HN", include_bytes!("../assets/flags/hn.svg")),
    ("HR", include_bytes!("../assets/flags/hr.svg")),
    ("HT", include_bytes!("../assets/flags/ht.svg")),
    ("HU", include_bytes!("../assets/flags/hu.svg")),
    ("ID", include_bytes!("../assets/flags/id.svg")),
    ("IE", include_bytes!("../assets/flags/ie.svg")),
    ("IL", include_bytes!("../assets/flags/il.svg")),
    ("IM", include_bytes!("../assets/flags/im.svg")),
    ("IN", include_bytes!("../assets/flags/in.svg")),
    ("IO", include_bytes!("../assets/flags/io.svg")),
    ("IQ", include_bytes!("../assets/flags/iq.svg")),
    ("IR", include_bytes!("../assets/flags/ir.svg")),
    ("IS", include_bytes!("../assets/flags/is.svg")),
    ("IT", include_bytes!("../assets/flags/it.svg")),
    ("JE", include_bytes!("../assets/flags/je.svg")),
    ("JM", include_bytes!("../assets/flags/jm.svg")),
    ("JO", include_bytes!("../assets/flags/jo.svg")),
    ("JP", include_bytes!("../assets/flags/jp.svg")),
    ("KE", include_bytes!("../assets/flags/ke.svg")),
    ("KG", include_bytes!("../assets/flags/kg.svg")),
    ("KH", include_bytes!("../assets/flags/kh.svg")),
    ("KI", include_bytes!("../assets/flags/ki.svg")),
    ("KM", include_bytes!("../assets/flags/km.svg")),
    ("KN", include_bytes!("../assets/flags/kn.svg")),
    ("KP", include_bytes!("../assets/flags/kp.svg")),
    ("KR", include_bytes!("../assets/flags/kr.svg")),
    ("KW", include_bytes!("../assets/flags/kw.svg")),
    ("KY", include_bytes!("../assets/flags/ky.svg")),
    ("KZ", include_bytes!("../assets/flags/kz.svg")),
    ("LA", include_bytes!("../assets/flags/la.svg")),
    ("LB", include_bytes!("../assets/flags/lb.svg")),
    ("LC", include_bytes!("../assets/flags/lc.svg")),
    ("LI", include_bytes!("../assets/flags/li.svg")),
    ("LK", include_bytes!("../assets/flags/lk.svg")),
    ("LR", include_bytes!("../assets/flags/lr.svg")),
    ("LS", include_bytes!("../assets/flags/ls.svg")),
    ("LT", include_bytes!("../assets/flags/lt.svg")),
    ("LU", include_bytes!("../assets/flags/lu.svg")),
    ("LV", include_bytes!("../assets/flags/lv.svg")),
    ("LY", include_bytes!("../assets/flags/ly.svg")),
    ("MA", include_bytes!("../assets/flags/ma.svg")),
    ("MC", include_bytes!("../assets/flags/mc.svg")),
    ("MD", include_bytes!("../assets/flags/md.svg")),
    ("ME", include_bytes!("../assets/flags/me.svg")),
    ("MF", include_bytes!("../assets/flags/mf.svg")),
    ("MG", include_bytes!("../assets/flags/mg.svg")),
    ("MH", include_bytes!("../assets/flags/mh.svg")),
    ("MK", include_bytes!("../assets/flags/mk.svg")),
    ("ML", include_bytes!("../assets/flags/ml.svg")),
    ("MM", include_bytes!("../assets/flags/mm.svg")),
    ("MN", include_bytes!("../assets/flags/mn.svg")),
    ("MO", include_bytes!("../assets/flags/mo.svg")),
    ("MP", include_bytes!("../assets/flags/mp.svg")),
    ("MQ", include_bytes!("../assets/flags/mq.svg")),
    ("MR", include_bytes!("../assets/flags/mr.svg")),
    ("MS", include_bytes!("../assets/flags/ms.svg")),
    ("MT", include_bytes!("../assets/flags/mt.svg")),
    ("MU", include_bytes!("../assets/flags/mu.svg")),
    ("MV", include_bytes!("../assets/flags/mv.svg")),
    ("MW", include_bytes!("../assets/flags/mw.svg")),
    ("MX", include_bytes!("../assets/flags/mx.svg")),
    ("MY", include_bytes!("../assets/flags/my.svg")),
    ("MZ", include_bytes!("../assets/flags/mz.svg")),
    ("NA", include_bytes!("../assets/flags/na.svg")),
    ("NC", include_bytes!("../assets/flags/nc.svg")),
    ("NE", include_bytes!("../assets/flags/ne.svg")),
    ("NF", include_bytes!("../assets/flags/nf.svg")),
    ("NG", include_bytes!("../assets/flags/ng.svg")),
    ("NI", include_bytes!("../assets/flags/ni.svg")),
    ("NL", include_bytes!("../assets/flags/nl.svg")),
    ("NO", include_bytes!("../assets/flags/no.svg")),
    ("NP", include_bytes!("../assets/flags/np.svg")),
    ("NR", include_bytes!("../assets/flags/nr.svg")),
    ("NU", include_bytes!("../assets/flags/nu.svg")),
    ("NZ", include_bytes!("../assets/flags/nz.svg")),
    ("OM", include_bytes!("../assets/flags/om.svg")),
    ("PA", include_bytes!("../assets/flags/pa.svg")),
    ("PE", include_bytes!("../assets/flags/pe.svg")),
    ("PF", include_bytes!("../assets/flags/pf.svg")),
    ("PG", include_bytes!("../assets/flags/pg.svg")),
    ("PH", include_bytes!("../assets/flags/ph.svg")),
    ("PK", include_bytes!("../assets/flags/pk.svg")),
    ("PL", include_bytes!("../assets/flags/pl.svg")),
    ("PM", include_bytes!("../assets/flags/pm.svg")),
    ("PN", include_bytes!("../assets/flags/pn.svg")),
    ("PR", include_bytes!("../assets/flags/pr.svg")),
    ("PS", include_bytes!("../assets/flags/ps.svg")),
    ("PT", include_bytes!("../assets/flags/pt.svg")),
    ("PW", include_bytes!("../assets/flags/pw.svg")),
    ("PY", include_bytes!("../assets/flags/py.svg")),
    ("QA", include_bytes!("../assets/flags/qa.svg")),
    ("RE", include_bytes!("../assets/flags/re.svg")),
    ("RO", include_bytes!("../assets/flags/ro.svg")),
    ("RS", include_bytes!("../assets/flags/rs.svg")),
    ("RU", include_bytes!("../assets/flags/ru.svg")),
    ("RW", include_bytes!("../assets/flags/rw.svg")),
    ("SA", include_bytes!("../assets/flags/sa.svg")),
    ("SB", include_bytes!("../assets/flags/sb.svg")),
    ("SC", include_bytes!("../assets/flags/sc.svg")),
    ("SD", include_bytes!("../assets/flags/sd.svg")),
    ("SE", include_bytes!("../assets/flags/se.svg")),
    ("SG", include_bytes!("../assets/flags/sg.svg")),
    ("SH", include_bytes!("../assets/flags/sh.svg")),
    ("SI", include_bytes!("../assets/flags/si.svg")),
    ("SJ", include_bytes!("../assets/flags/sj.svg")),
    ("SK", include_bytes!("../assets/flags/sk.svg")),
    ("SL", include_bytes!("../assets/flags/sl.svg")),
    ("SM", include_bytes!("../assets/flags/sm.svg")),
    ("SN", include_bytes!("../assets/flags/sn.svg")),
    ("SO", include_bytes!("../assets/flags/so.svg")),
    ("SR", include_bytes!("../assets/flags/sr.svg")),
    ("SS", include_bytes!("../assets/flags/ss.svg")),
    ("ST", include_bytes!("../assets/flags/st.svg")),
    ("SV", include_bytes!("../assets/flags/sv.svg")),
    ("SX", include_bytes!("../assets/flags/sx.svg")),
    ("SY", include_bytes!("../assets/flags/sy.svg")),
    ("SZ", include_bytes!("../assets/flags/sz.svg")),
    ("TC", include_bytes!("../assets/flags/tc.svg")),
    ("TD", include_bytes!("../assets/flags/td.svg")),
    ("TF", include_bytes!("../assets/flags/tf.svg")),
    ("TG", include_bytes!("../assets/flags/tg.svg")),
    ("TH", include_bytes!("../assets/flags/th.svg")),
    ("TJ", include_bytes!("../assets/flags/tj.svg")),
    ("TK", include_bytes!("../assets/flags/tk.svg")),
    ("TL", include_bytes!("../assets/flags/tl.svg")),
    ("TM", include_bytes!("../assets/flags/tm.svg")),
    ("TN", include_bytes!("../assets/flags/tn.svg")),
    ("TO", include_bytes!("../assets/flags/to.svg")),
    ("TR", include_bytes!("../assets/flags/tr.svg")),
    ("TT", include_bytes!("../assets/flags/tt.svg")),
    ("TV", include_bytes!("../assets/flags/tv.svg")),
    ("TW", include_bytes!("../assets/flags/tw.svg")),
    ("TZ", include_bytes!("../assets/flags/tz.svg")),
    ("UA", include_bytes!("../assets/flags/ua.svg")),
    ("UG", include_bytes!("../assets/flags/ug.svg")),
    ("UM", include_bytes!("../assets/flags/um.svg")),
    ("US", include_bytes!("../assets/flags/us.svg")),
    ("UY", include_bytes!("../assets/flags/uy.svg")),
    ("UZ", include_bytes!("../assets/flags/uz.svg")),
    ("VA", include_bytes!("../assets/flags/va.svg")),
    ("VC", include_bytes!("../assets/flags/vc.svg")),
    ("VE", include_bytes!("../assets/flags/ve.svg")),
    ("VG", include_bytes!("../assets/flags/vg.svg")),
    ("VI", include_bytes!("../assets/flags/vi.svg")),
    ("VN", include_bytes!("../assets/flags/vn.svg")),
    ("VU", include_bytes!("../assets/flags/vu.svg")),
    ("WF", include_bytes!("../assets/flags/wf.svg")),
    ("WS", include_bytes!("../assets/flags/ws.svg")),
    ("XK", include_bytes!("../assets/flags/xk.svg")),
    ("YE", include_bytes!("../assets/flags/ye.svg")),
    ("YT", include_bytes!("../assets/flags/yt.svg")),
    ("ZA", include_bytes!("../assets/flags/za.svg")),
    ("ZM", include_bytes!("../assets/flags/zm.svg")),
    ("ZW", include_bytes!("../assets/flags/zw.svg")),
];
static NAMED: OnceLock<BTreeMap<&'static str, Flag>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Flag {
    code: &'static str,
    drawing: &'static [u8],
}

impl Flag {
    pub(crate) fn of(code: &str) -> Option<Self> {
        FLAGS
            .binary_search_by(|(known, _)| {
                known
                    .bytes()
                    .cmp(code.bytes().map(|letter| letter.to_ascii_uppercase()))
            })
            .ok()
            .and_then(|place| FLAGS.get(place))
            .map(|&(known, drawing)| Self {
                code: known,
                drawing,
            })
    }

    pub(crate) fn named(name: &str) -> Option<Self> {
        NAMED
            .get_or_init(|| {
                FLAGS
                    .iter()
                    .filter_map(|&(code, drawing)| {
                        let country = Country {
                            code: code.to_owned(),
                        };
                        country.name().map(|known| (known, Self { code, drawing }))
                    })
                    .collect()
            })
            .get(name)
            .copied()
            .or_else(|| Self::of(name))
    }

    pub(crate) fn code(self) -> &'static str {
        self.code
    }

    fn path(self, scale: f32) -> String {
        format!("{FOLDER}{}/{}.svg", tokens::dot_pixels(scale), self.code)
    }
}

pub(crate) fn drawing(path: &str) -> Option<Vec<u8>> {
    let (size_text, file) = path.strip_prefix(FOLDER)?.split_once('/')?;
    let pixels = size_text
        .parse::<f32>()
        .ok()
        .filter(|whole| whole.is_finite() && *whole >= 1.0 && whole.fract() == 0.0)?;
    let flag = Flag::of(file.strip_suffix(".svg")?)?;
    let text = str::from_utf8(flag.drawing).ok()?;
    let size = format!(
        "width=\"{}\" height=\"{}\"",
        WIDE_DOTS * pixels / SMOOTH_SVG_SCALE_FACTOR,
        TALL_DOTS * pixels / SMOOTH_SVG_SCALE_FACTOR
    );
    Some(text.replacen(DRAWN_SIZE, &size, 1).into_bytes())
}

pub(crate) fn mark(flag: Option<Flag>, scale: f32, tokens: Tokens) -> AnyElement {
    let tall = tokens::icon_side(scale);
    let wide = tall * WIDE_DOTS / TALL_DOTS;
    match flag {
        Some(found) => img(found.path(scale))
            .debug_selector(|| format!("flag {}", found.code))
            .flex_none()
            .w(px(wide))
            .h(px(tall))
            .into_any_element(),
        None => div()
            .debug_selector(|| "globe".to_owned())
            .flex()
            .flex_none()
            .justify_center()
            .w(px(wide))
            .child(Icon::Globe.draw(tokens.faint, tall))
            .into_any_element(),
    }
}
