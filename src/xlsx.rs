//! Zero-dependency Pure-Rust PKZIP (IEEE CRC-32) + ECMA-376 OOXML `.xlsx` and Multi-Chart DrawingML generator.

#[derive(Debug, Clone)]
pub enum CellVal {
    Empty,
    Text(String),
    Num(f64),
    /// Style index: 0=normal, 1=header navy, 2=OK green, 3=WARN amber, 4=CRIT red.
    StyledText(String, u32),
    StyledNum(f64, u32),
}

#[derive(Debug, Clone)]
pub struct Worksheet {
    pub name: String,
    pub rows: Vec<Vec<CellVal>>,
}

#[derive(Debug, Clone)]
pub struct ChartSeriesRef {
    pub title: String,
    pub sheet_name: String,
    pub col_letter: String,
    pub row_start: usize,
    pub row_end: usize,
    pub color_hex: String,
}

#[derive(Debug, Clone)]
pub struct NativeLineChartSpec {
    pub chart_title: String,
    pub category_sheet: String,
    pub category_col: String,
    pub row_start: usize,
    pub row_end: usize,
    pub series: Vec<ChartSeriesRef>,
}

pub fn col_index_to_letter(mut idx: usize) -> String {
    let mut s = String::new();
    loop {
        let rem = idx % 26;
        s.insert(0, (b'A' + rem as u8) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    s
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\r' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn sanitize_sheet_name(name: &str, idx: usize) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '\\' | '/' | '?' | '*' | '[' | ']' | ':') {
                '-'
            } else {
                c
            }
        })
        .take(31)
        .collect();
    if cleaned.trim().is_empty() {
        format!("Sheet{}", idx + 1)
    } else {
        cleaned
    }
}

/// Build an `.xlsx` workbook with `sheets` and optional stacked native Excel line charts.
pub fn build_xlsx_bytes(
    sheets: &[Worksheet],
    chart_sheet: Option<(&Worksheet, &[NativeLineChartSpec])>,
) -> Vec<u8> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let valid_charts: Vec<&NativeLineChartSpec> = chart_sheet
        .map(|(_, list)| {
            list.iter()
                .filter(|c| !c.series.is_empty() && c.row_end >= c.row_start)
                .collect()
        })
        .unwrap_or_default();
    let has_chart_sheet = chart_sheet.is_some() && !valid_charts.is_empty();
    let total_data_sheets = sheets.len();

    let mut ct = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>"#,
    );
    for i in 0..total_data_sheets {
        ct.push_str(&format!(
            "\n  <Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
            i + 1
        ));
    }
    if has_chart_sheet {
        let chart_sheet_num = total_data_sheets + 1;
        ct.push_str(&format!(
            "\n  <Override PartName=\"/xl/worksheets/sheet{chart_sheet_num}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
             \n  <Override PartName=\"/xl/drawings/drawing1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.drawing+xml\"/>"
        ));
        for ci in 0..valid_charts.len() {
            ct.push_str(&format!(
                "\n  <Override PartName=\"/xl/charts/chart{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.drawingml.chart+xml\"/>",
                ci + 1
            ));
        }
    }
    ct.push_str("\n</Types>");
    files.push(("[Content_Types].xml".into(), ct.into_bytes()));

    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    files.push(("_rels/.rels".into(), root_rels.as_bytes().to_vec()));

    let mut wb = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>"#,
    );
    let mut wb_rels = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>"#,
    );

    for (i, sh) in sheets.iter().enumerate() {
        let snum = i + 1;
        let sname = xml_escape(&sanitize_sheet_name(&sh.name, i));
        wb.push_str(&format!(
            "\n    <sheet name=\"{sname}\" sheetId=\"{snum}\" r:id=\"rIdSheet{snum}\"/>"
        ));
        wb_rels.push_str(&format!(
            "\n  <Relationship Id=\"rIdSheet{snum}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{snum}.xml\"/>"
        ));
    }
    if let (true, Some((chart_ws_meta, _))) = (has_chart_sheet, chart_sheet) {
        let snum = total_data_sheets + 1;
        let sname = xml_escape(&sanitize_sheet_name(&chart_ws_meta.name, total_data_sheets));
        wb.push_str(&format!(
            "\n    <sheet name=\"{sname}\" sheetId=\"{snum}\" r:id=\"rIdSheet{snum}\"/>"
        ));
        wb_rels.push_str(&format!(
            "\n  <Relationship Id=\"rIdSheet{snum}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{snum}.xml\"/>"
        ));
    }
    wb.push_str("\n  </sheets>\n</workbook>");
    wb_rels.push_str("\n</Relationships>");
    files.push(("xl/workbook.xml".into(), wb.into_bytes()));
    files.push(("xl/_rels/workbook.xml.rels".into(), wb_rels.into_bytes()));

    let styles = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="5">
    <font><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF065F46"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF92400E"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF991B1B"/><name val="Calibri"/></font>
  </fonts>
  <fills count="6">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFD1FAE5"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFCBD5E1"/></left>
      <right style="thin"><color rgb="FFCBD5E1"/></right>
      <top style="thin"><color rgb="FFCBD5E1"/></top>
      <bottom style="thin"><color rgb="FFCBD5E1"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="5">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="4" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
  </cellXfs>
</styleSheet>"#;
    files.push(("xl/styles.xml".into(), styles.as_bytes().to_vec()));

    for (idx, sh) in sheets.iter().enumerate() {
        files.push((
            format!("xl/worksheets/sheet{}.xml", idx + 1),
            render_worksheet_xml(sh, None).into_bytes(),
        ));
    }

    if let (true, Some((chart_ws_meta, _))) = (has_chart_sheet, chart_sheet) {
        let snum = total_data_sheets + 1;
        let chart_ws_xml = render_worksheet_xml(chart_ws_meta, Some("rIdDrawing1"));
        let chart_ws_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdDrawing1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/>
</Relationships>"#;

        let mut drawing_xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">"#,
        );
        let mut drawing_rels = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
        );

        for (ci, cspec) in valid_charts.iter().enumerate() {
            let chart_num = ci + 1;
            let from_row = 3 + ci * 20;
            let to_row = from_row + 18;
            drawing_xml.push_str(&format!(
                r#"
  <xdr:twoCellAnchor>
    <xdr:from><xdr:col>0</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{from_row}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>
    <xdr:to><xdr:col>15</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{to_row}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>
    <xdr:graphicFrame macro="">
      <xdr:nvGraphicFramePr>
        <xdr:cNvPr id="{}" name="RustMonChart{chart_num}"/>
        <xdr:cNvGraphicFramePr/>
      </xdr:nvGraphicFramePr>
      <xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm>
      <a:graphic>
        <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart">
          <c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:id="rIdChart{chart_num}"/>
        </a:graphicData>
      </a:graphic>
    </xdr:graphicFrame>
    <xdr:clientData/>
  </xdr:twoCellAnchor>"#,
                chart_num + 1
            ));
            drawing_rels.push_str(&format!(
                "\n  <Relationship Id=\"rIdChart{chart_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart\" Target=\"../charts/chart{chart_num}.xml\"/>"
            ));
            files.push((
                format!("xl/charts/chart{chart_num}.xml"),
                render_line_chart_xml(cspec).into_bytes(),
            ));
        }

        drawing_xml.push_str("\n</xdr:wsDr>");
        drawing_rels.push_str("\n</Relationships>");

        files.push((
            format!("xl/worksheets/sheet{snum}.xml"),
            chart_ws_xml.into_bytes(),
        ));
        files.push((
            format!("xl/worksheets/_rels/sheet{snum}.xml.rels"),
            chart_ws_rels.as_bytes().to_vec(),
        ));
        files.push(("xl/drawings/drawing1.xml".into(), drawing_xml.into_bytes()));
        files.push((
            "xl/drawings/_rels/drawing1.xml.rels".into(),
            drawing_rels.into_bytes(),
        ));
    }

    pack_zip_store(&files)
}

fn render_worksheet_xml(sh: &Worksheet, drawing_rid: Option<&str>) -> String {
    let max_cols = sh.rows.iter().map(|r| r.len()).max().unwrap_or(1).max(1);
    let mut col_widths = vec![12usize; max_cols];
    for row in sh.rows.iter().take(200) {
        for (ci, cell) in row.iter().enumerate() {
            let len = match cell {
                CellVal::Empty => 0,
                CellVal::Text(s) | CellVal::StyledText(s, _) => s.chars().count(),
                CellVal::Num(n) | CellVal::StyledNum(n, _) => format!("{n:.3}").len(),
            };
            col_widths[ci] = col_widths[ci].max(len.min(50) + 3);
        }
    }

    let mut xml = String::with_capacity(sh.rows.len() * 120 + 512);
    xml.push_str(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <cols>"#,
    );
    for (ci, w) in col_widths.iter().enumerate() {
        let col_num = ci + 1;
        xml.push_str(&format!(
            "<col min=\"{col_num}\" max=\"{col_num}\" width=\"{w}\" customWidth=\"1\"/>"
        ));
    }
    xml.push_str("</cols><sheetData>");

    for (ri, row) in sh.rows.iter().enumerate() {
        let rnum = ri + 1;
        let is_hdr = ri == 0;
        xml.push_str(&format!("<row r=\"{rnum}\">"));
        for (ci, cell) in row.iter().enumerate() {
            let addr = format!("{}{}", col_index_to_letter(ci), rnum);
            match cell {
                CellVal::Empty => {}
                CellVal::Num(n) if n.is_finite() => {
                    let s_idx = if is_hdr { 1 } else { 0 };
                    xml.push_str(&format!("<c r=\"{addr}\" s=\"{s_idx}\"><v>{n}</v></c>"));
                }
                CellVal::StyledNum(n, st) if n.is_finite() => {
                    xml.push_str(&format!("<c r=\"{addr}\" s=\"{st}\"><v>{n}</v></c>"));
                }
                CellVal::Num(_) | CellVal::StyledNum(_, _) => {}
                CellVal::Text(t) => {
                    let s_idx = if is_hdr { 1 } else { 0 };
                    xml.push_str(&format!(
                        "<c r=\"{addr}\" s=\"{s_idx}\" t=\"inlineStr\"><is><t>{}</t></is></c>",
                        xml_escape(t)
                    ));
                }
                CellVal::StyledText(t, st) => {
                    xml.push_str(&format!(
                        "<c r=\"{addr}\" s=\"{st}\" t=\"inlineStr\"><is><t>{}</t></is></c>",
                        xml_escape(t)
                    ));
                }
            }
        }
        xml.push_str("</row>");
    }
    xml.push_str("</sheetData>");
    if let Some(rid) = drawing_rid {
        xml.push_str(&format!("<drawing r:id=\"{rid}\"/>"));
    }
    xml.push_str("</worksheet>");
    xml
}

fn render_line_chart_xml(cs: &NativeLineChartSpec) -> String {
    let cat_sheet = cs.category_sheet.replace('\'', "''");
    let cat_formula = format!(
        "'{cat_sheet}'!${}${}:${}${}",
        cs.category_col, cs.row_start, cs.category_col, cs.row_end
    );

    let mut ser_xml = String::new();
    for (idx, s) in cs.series.iter().enumerate() {
        let val_sheet = s.sheet_name.replace('\'', "''");
        let val_formula = format!(
            "'{val_sheet}'!${}${}:${}${}",
            s.col_letter, s.row_start, s.col_letter, s.row_end
        );
        ser_xml.push_str(&format!(
            r#"<c:ser>
          <c:idx val="{idx}"/>
          <c:order val="{idx}"/>
          <c:tx><c:v>{title}</c:v></c:tx>
          <c:spPr><a:ln w="22225"><a:solidFill><a:srgbClr val="{color}"/></a:solidFill></a:ln></c:spPr>
          <c:marker><c:symbol val="none"/></c:marker>
          <c:cat><c:strRef><c:f>{cat_f}</c:f></c:strRef></c:cat>
          <c:val><c:numRef><c:f>{val_f}</c:f></c:numRef></c:val>
        </c:ser>"#,
            idx = idx,
            title = xml_escape(&s.title),
            color = xml_escape(&s.color_hex),
            cat_f = xml_escape(&cat_formula),
            val_f = xml_escape(&val_formula),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <c:chart>
    <c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title>
    <c:plotArea>
      <c:layout/>
      <c:lineChart>
        <c:grouping val="standard"/>
        {}
        <c:axId val="101"/>
        <c:axId val="102"/>
      </c:lineChart>
      <c:catAx>
        <c:axId val="101"/>
        <c:scaling><c:orientation val="minMax"/></c:scaling>
        <c:delete val="0"/>
        <c:axPos val="b"/>
        <c:crossAx val="102"/>
      </c:catAx>
      <c:valAx>
        <c:axId val="102"/>
        <c:scaling><c:orientation val="minMax"/></c:scaling>
        <c:delete val="0"/>
        <c:axPos val="l"/>
        <c:majorGridlines/>
        <c:crossAx val="101"/>
      </c:valAx>
    </c:plotArea>
    <c:legend><c:legendPos val="b"/><c:overlay val="0"/></c:legend>
    <c:plotVisOnly val="1"/>
    <c:dispBlanksAs val="gap"/>
  </c:chart>
</c:chartSpace>"#,
        xml_escape(&cs.chart_title),
        ser_xml
    )
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn pack_zip_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, content) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(content);
        let size = content.len() as u32;
        let local_offset = out.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x5821u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);

        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0x5821u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn column_letters_and_xml_escape() {
        assert_eq!(col_index_to_letter(0), "A");
        assert_eq!(col_index_to_letter(25), "Z");
        assert_eq!(col_index_to_letter(26), "AA");
        assert_eq!(xml_escape("A&B<C>'D\""), "A&amp;B&lt;C&gt;&apos;D&quot;");
    }

    #[test]
    fn generates_valid_pkzip_xlsx_with_multi_charts_and_empty_cells() {
        let ws = Worksheet {
            name: "Data Time-Series".into(),
            rows: vec![
                vec![
                    CellVal::StyledText("Waktu".into(), 1),
                    CellVal::StyledText("CPU (%)".into(), 1),
                ],
                vec![
                    CellVal::Text("2026-12-01 10:00".into()),
                    CellVal::StyledNum(18.5, 2),
                ],
                vec![CellVal::Text("2026-12-01 10:05".into()), CellVal::Empty],
                vec![CellVal::Text("2026-12-01 10:10".into()), CellVal::Num(82.1)],
            ],
        };
        let chart_ws = Worksheet {
            name: "Grafik Metrik".into(),
            rows: vec![
                vec![CellVal::Text("Target Host".into())],
                vec![CellVal::Text("BCPKDR-ADMPROG-YUVAN".into())],
            ],
        };
        let charts = vec![NativeLineChartSpec {
            chart_title: "Histori CPU".into(),
            category_sheet: "Data Time-Series".into(),
            category_col: "A".into(),
            row_start: 2,
            row_end: 4,
            series: vec![ChartSeriesRef {
                title: "CPU (%)".into(),
                sheet_name: "Data Time-Series".into(),
                col_letter: "B".into(),
                row_start: 2,
                row_end: 4,
                color_hex: "10B981".into(),
            }],
        }];
        let bytes = build_xlsx_bytes(&[ws], Some((&chart_ws, &charts)));
        assert!(bytes.starts_with(b"PK\x03\x04"));
        assert!(bytes.windows(4).any(|w| w == b"PK\x05\x06"));
    }
}
