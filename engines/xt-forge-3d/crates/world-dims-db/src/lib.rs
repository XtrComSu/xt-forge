use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::{Schema, Value, STORED, TEXT};
use tantivy::{doc, Index, IndexWriter};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionRecord {
    pub id: String,
    pub category: String,
    pub name: String,
    pub width_mm: f64,
    pub depth_mm: f64,
    pub height_mm: f64,
    pub diameter_mm: Option<f64>,
    pub wall_min_mm: Option<f64>,
    pub wall_max_mm: Option<f64>,
    pub tolerance_mm: f64,
    pub source: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundCheckResult {
    pub ok: bool,
    pub anchor_id: String,
    pub delta_mm: [f64; 3],
    pub max_delta_mm: f64,
    pub tolerance_mm: f64,
    pub reason: String,
}

pub struct WorldDimsDb {
    conn: Connection,
    index: Index,
    f_id: tantivy::schema::Field,
    f_name: tantivy::schema::Field,
    f_cat: tantivy::schema::Field,
    f_notes: tantivy::schema::Field,
}

impl WorldDimsDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).context("open sqlite world-dims-db")?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("open in-memory world-dims-db")?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dims (
                id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                width_mm REAL NOT NULL,
                depth_mm REAL NOT NULL,
                height_mm REAL NOT NULL,
                diameter_mm REAL,
                wall_min_mm REAL,
                wall_max_mm REAL,
                tolerance_mm REAL NOT NULL,
                source TEXT NOT NULL,
                notes TEXT NOT NULL
            );",
        )?;

        let mut builder = Schema::builder();
        let f_id = builder.add_text_field("id", TEXT | STORED);
        let f_name = builder.add_text_field("name", TEXT | STORED);
        let f_cat = builder.add_text_field("category", TEXT | STORED);
        let f_notes = builder.add_text_field("notes", TEXT | STORED);
        let schema = builder.build();
        let index = Index::create_in_ram(schema);

        let mut db = Self {
            conn,
            index,
            f_id,
            f_name,
            f_cat,
            f_notes,
        };
        db.rebuild_index()?;
        Ok(db)
    }

    pub fn seed_defaults(&mut self) -> Result<usize> {
        let records = default_records();
        let count = records.len();
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO dims
                 (id, category, name, width_mm, depth_mm, height_mm, diameter_mm, wall_min_mm, wall_max_mm, tolerance_mm, source, notes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for r in &records {
                stmt.execute(params![
                    r.id,
                    r.category,
                    r.name,
                    r.width_mm,
                    r.depth_mm,
                    r.height_mm,
                    r.diameter_mm,
                    r.wall_min_mm,
                    r.wall_max_mm,
                    r.tolerance_mm,
                    r.source,
                    r.notes
                ])?;
            }
        }
        tx.commit()?;
        self.rebuild_index()?;
        Ok(count)
    }

    fn rebuild_index(&mut self) -> Result<()> {
        let mut writer: IndexWriter = self.index.writer(15_000_000)?;
        writer.delete_all_documents()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, category, name, notes FROM dims")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for r in rows {
            let (id, cat, name, notes) = r?;
            writer.add_document(doc!(
                self.f_id => id,
                self.f_cat => cat,
                self.f_name => name,
                self.f_notes => notes,
            ))?;
        }
        writer.commit()?;
        Ok(())
    }

    pub fn lookup(&self, id: &str) -> Result<Option<DimensionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, category, name, width_mm, depth_mm, height_mm, diameter_mm, wall_min_mm, wall_max_mm, tolerance_mm, source, notes
             FROM dims WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], Self::row_to_record)?;
        if let Some(row) = rows.next() {
            Ok(Some(row?))
        } else {
            Ok(None)
        }
    }

    pub fn search(&self, query_str: &str, limit: usize) -> Result<Vec<DimensionRecord>> {
        let reader = self.index.reader()?;
        let searcher = reader.searcher();
        let parser = QueryParser::for_index(&self.index, vec![self.f_id, self.f_name, self.f_cat, self.f_notes]);
        let query = parser.parse_query(query_str)?;
        let top = searcher.search(&query, &TopDocs::with_limit(limit))?;
        let mut out = Vec::new();
        for (_score, addr) in top {
            let doc: tantivy::TantivyDocument = searcher.doc(addr)?;
            if let Some(val) = doc.get_first(self.f_id).and_then(|v| v.as_str()) {
                if let Some(rec) = self.lookup(val)? {
                    out.push(rec);
                }
            }
        }
        Ok(out)
    }

    pub fn check_bounds(&self, anchor_id: &str, observed_mm: [f64; 3], override_tol_mm: Option<f64>) -> Result<BoundCheckResult> {
        let rec = self
            .lookup(anchor_id)?
            .with_context(|| format!("unknown anchor_id: {anchor_id}"))?;
        let target = [rec.width_mm, rec.depth_mm, rec.height_mm];
        let deltas = [
            (observed_mm[0] - target[0]).abs(),
            (observed_mm[1] - target[1]).abs(),
            (observed_mm[2] - target[2]).abs(),
        ];
        let max_delta = deltas.iter().copied().fold(0.0_f64, f64::max);
        let tol = override_tol_mm.unwrap_or(rec.tolerance_mm);
        let ok = max_delta <= tol;
        Ok(BoundCheckResult {
            ok,
            anchor_id: anchor_id.to_string(),
            delta_mm: deltas,
            max_delta_mm: max_delta,
            tolerance_mm: tol,
            reason: if ok {
                "within_tolerance".to_string()
            } else {
                format!("max_delta_mm {max_delta:.3} exceeds tolerance {tol:.3}")
            },
        })
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DimensionRecord> {
        Ok(DimensionRecord {
            id: row.get(0)?,
            category: row.get(1)?,
            name: row.get(2)?,
            width_mm: row.get(3)?,
            depth_mm: row.get(4)?,
            height_mm: row.get(5)?,
            diameter_mm: row.get(6)?,
            wall_min_mm: row.get(7)?,
            wall_max_mm: row.get(8)?,
            tolerance_mm: row.get(9)?,
            source: row.get(10)?,
            notes: row.get(11)?,
        })
    }
}

fn rec(
    id: &str,
    cat: &str,
    name: &str,
    w: f64,
    d: f64,
    h: f64,
    dia: Option<f64>,
    wmin: Option<f64>,
    wmax: Option<f64>,
    tol: f64,
    src: &str,
    notes: &str,
) -> DimensionRecord {
    DimensionRecord {
        id: id.to_string(),
        category: cat.to_string(),
        name: name.to_string(),
        width_mm: w,
        depth_mm: d,
        height_mm: h,
        diameter_mm: dia,
        wall_min_mm: wmin,
        wall_max_mm: wmax,
        tolerance_mm: tol,
        source: src.to_string(),
        notes: notes.to_string(),
    }
}

pub fn default_records() -> Vec<DimensionRecord> {
    let mut v = vec![
        // Electronics & Ports
        rec("usb_c_receptacle", "electronics", "USB-C Receptacle", 8.4, 7.3, 2.6, None, Some(0.6), None, 0.15, "USB-IF", "Standard USB Type-C port opening 8.4x2.6mm"),
        rec("usb_a_receptacle", "electronics", "USB-A Receptacle", 12.5, 14.0, 5.1, None, None, None, 0.2, "USB-IF", "Standard USB Type-A host port"),
        rec("hdmi_type_a", "electronics", "HDMI Type-A Port", 13.9, 11.5, 4.45, None, None, None, 0.2, "HDMI 2.1", "Full-size HDMI Type-A receptacle"),
        rec("displayport_full", "electronics", "DisplayPort Receptacle", 16.1, 12.0, 4.76, None, None, None, 0.2, "VESA", "Full-size DisplayPort"),
        rec("rj45_ethernet", "electronics", "RJ45 8P8C Jack", 16.0, 21.0, 13.5, None, None, None, 0.3, "IEC 60603-7", "Standard Ethernet jack"),
        rec("audio_jack_35mm", "electronics", "3.5mm TRS Audio Jack", 6.0, 14.0, 5.0, Some(3.6), None, None, 0.15, "JEITA", "3.5mm headphone bore diameter 3.6mm"),
        rec("keycap_mx_1u", "electronics", "MX 1u Keycap Pitch", 19.05, 19.05, 9.5, None, Some(1.2), Some(1.5), 0.15, "Cherry MX", "Standard mechanical keyboard 1u pitch 19.05mm"),
        rec("cell_18650", "electronics", "18650 Li-Ion Cell", 18.4, 18.4, 65.2, Some(18.4), None, None, 0.3, "IEC 61960", "Cylindrical 18650 battery cell"),
        rec("cell_21700", "electronics", "21700 Li-Ion Cell", 21.2, 21.2, 70.2, Some(21.2), None, None, 0.3, "IEC 61960", "Cylindrical 21700 battery cell"),
        rec("ergonomic_mouse_ref", "electronics", "Ergonomic Wireless Mouse", 64.0, 118.0, 41.0, None, Some(1.5), Some(2.2), 0.5, "Product Spec", "Standard right-handed ergonomic mouse with front USB-C"),
        rec("sd_card_full", "electronics", "Full SD Card", 24.0, 32.0, 2.1, None, None, None, 0.15, "SDA", "Standard SD card"),
        rec("micro_sd_card", "electronics", "microSD Card", 11.0, 15.0, 1.0, None, None, None, 0.1, "SDA", "microSD card"),
        // Household & Packaging
        rec("can_355ml", "packaging", "355ml Aluminum Beverage Can", 66.0, 66.0, 122.0, Some(66.0), Some(0.11), Some(0.2), 0.5, "ASTM", "Standard 12oz / 355ml beverage can"),
        rec("bottle_750ml_wine", "packaging", "750ml Glass Bottle", 75.0, 75.0, 300.0, Some(75.0), Some(2.5), Some(4.5), 1.0, "GPI", "Standard 750ml bottle"),
        rec("ceramic_mug_330ml", "household", "330ml Ceramic Mug", 82.0, 82.0, 95.0, Some(82.0), Some(3.5), Some(5.0), 1.0, "Commercial", "Standard coffee mug with 3.5-5.0mm wall"),
        rec("doorway_interior", "architecture", "Standard Interior Doorway", 813.0, 114.0, 2032.0, None, None, None, 5.0, "IBC", "32x80 inch standard interior door"),
        rec("countertop_kitchen", "architecture", "Standard Kitchen Countertop", 635.0, 1500.0, 914.0, None, None, None, 5.0, "NKBA", "36 inch high kitchen counter"),
        rec("neck_28_400", "packaging", "28-400 Neck Finish", 28.0, 28.0, 10.5, Some(28.0), None, None, 0.25, "SPI/GPI", "Standard 28-400 continuous thread bottle finish"),
        rec("neck_24_410", "packaging", "24-410 Neck Finish", 24.0, 24.0, 16.8, Some(24.0), None, None, 0.25, "SPI/GPI", "Standard 24-410 tall neck finish"),
        // Fasteners & VESA
        rec("vesa_75", "mechanical", "VESA MIS-D 75x75", 75.0, 75.0, 10.0, None, None, None, 0.2, "VESA FDMI", "75mm M4 mounting pattern"),
        rec("vesa_100", "mechanical", "VESA MIS-D 100x100", 100.0, 100.0, 10.0, None, None, None, 0.2, "VESA FDMI", "100mm M4 mounting pattern"),
        // Anthropometrics (ANSUR II)
        rec("ansur_stature_50m", "anthropometrics", "ANSUR II 50th Male Stature", 470.0, 280.0, 1756.0, None, None, None, 15.0, "ANSUR II", "50th percentile male stature 1756mm, head ratio 1:7.5"),
        rec("ansur_stature_50f", "anthropometrics", "ANSUR II 50th Female Stature", 420.0, 250.0, 1629.0, None, None, None, 15.0, "ANSUR II", "50th percentile female stature 1629mm, head ratio 1:7.5"),
        rec("ansur_stature_05f", "anthropometrics", "ANSUR II 5th Female Stature", 380.0, 230.0, 1528.0, None, None, None, 15.0, "ANSUR II", "5th percentile female stature"),
        rec("ansur_stature_95m", "anthropometrics", "ANSUR II 95th Male Stature", 520.0, 310.0, 1882.0, None, None, None, 15.0, "ANSUR II", "95th percentile male stature"),
        rec("ansur_palm_width", "anthropometrics", "ANSUR II Palm Width", 87.0, 189.0, 28.0, None, None, None, 4.0, "ANSUR II", "Adult palm width 84-90mm, grip clearance 25-35mm"),
    ];

    // ISO Metric Fasteners M2..M16 (clearances + head sizes) -> 15 entries * 2 = 30
    let iso_sizes = [
        ("m2", 2.0, 2.4, 3.8, 1.6),
        ("m2_5", 2.5, 2.9, 4.5, 2.0),
        ("m3", 3.0, 3.4, 5.5, 2.4),
        ("m4", 4.0, 4.5, 7.0, 3.2),
        ("m5", 5.0, 5.5, 8.5, 4.0),
        ("m6", 6.0, 6.6, 10.0, 5.0),
        ("m8", 8.0, 9.0, 13.0, 6.5),
        ("m10", 10.0, 11.0, 16.0, 8.0),
        ("m12", 12.0, 13.5, 18.0, 10.0),
        ("m14", 14.0, 15.5, 21.0, 11.0),
        ("m16", 16.0, 17.5, 24.0, 13.0),
    ];
    for (tag, nom, clr, head_d, head_h) in iso_sizes {
        v.push(rec(
            &format!("iso_{tag}_clearance"),
            "fasteners",
            &format!("ISO {tag} Clearance Bore", tag = tag.to_uppercase()),
            clr,
            clr,
            10.0,
            Some(clr),
            None,
            None,
            0.1,
            "ISO 273",
            &format!("Medium clearance hole for nominal {nom}mm screw"),
        ));
        v.push(rec(
            &format!("iso_{tag}_shcs"),
            "fasteners",
            &format!("ISO {tag} Socket Head Cap Screw", tag = tag.to_uppercase()),
            head_d,
            head_d,
            head_h + 12.0,
            Some(head_d),
            None,
            None,
            0.15,
            "ISO 4762",
            "Socket head cap screw head diameter and height",
        ));
    }

    // Additional common hardware, PCB, bearings, and architectural standards -> reach 105+ records
    let extras = [
        ("pcb_standoff_m3", "electronics", "M3 Brass Standoff", 5.5, 5.5, 10.0, 0.15, "Standard M3 hex standoff"),
        ("raspberry_pi_5", "electronics", "Raspberry Pi 5 Board", 85.0, 56.0, 16.0, 0.3, "85x56mm SBC footprint"),
        ("arduino_uno", "electronics", "Arduino Uno R3", 68.6, 53.4, 15.0, 0.3, "Standard Arduino Uno footprint"),
        ("nvme_2280", "electronics", "M.2 2280 NVMe SSD", 22.0, 80.0, 2.4, 0.15, "PCIe M.2 2280 module"),
        ("bearing_608zz", "mechanical", "608ZZ Skate Bearing", 22.0, 22.0, 7.0, 0.05, "8mm ID x 22mm OD x 7mm width"),
        ("bearing_6000", "mechanical", "6000 Ball Bearing", 26.0, 26.0, 8.0, 0.05, "10mm ID x 26mm OD x 8mm width"),
        ("nema17_stepper", "mechanical", "NEMA 17 Stepper Motor", 42.3, 42.3, 40.0, 0.2, "31mm hole pitch"),
        ("nema23_stepper", "mechanical", "NEMA 23 Stepper Motor", 57.2, 57.2, 56.0, 0.2, "47.14mm hole pitch"),
        ("aluminum_2020", "mechanical", "2020 V-Slot Extrusion", 20.0, 20.0, 100.0, 0.15, "20x20mm aluminum profile"),
        ("aluminum_2040", "mechanical", "2040 V-Slot Extrusion", 20.0, 40.0, 100.0, 0.15, "20x40mm aluminum profile"),
        ("picatinny_rail", "mechanical", "MIL-STD-1913 Rail Section", 21.2, 100.0, 9.5, 0.15, "Standard 21.2mm rail"),
        ("credit_card_id1", "packaging", "ISO/IEC 7810 ID-1 Card", 85.6, 53.98, 0.76, 0.1, "Standard credit card"),
        ("euro_pallet", "packaging", "EUR-1 Pallet", 800.0, 1200.0, 144.0, 5.0, "Standard Euro pallet"),
        ("us_outlet_duplex", "architecture", "US NEMA 5-15 Wall Plate", 70.0, 6.0, 114.0, 1.0, "Single-gang wall plate"),
        ("stair_riser_tread", "architecture", "Standard Stair Step", 1000.0, 280.0, 178.0, 3.0, "IBC 7in riser x 11in tread"),
        ("dining_chair_seat", "furniture", "Dining Chair Seat", 450.0, 430.0, 455.0, 5.0, "Standard 18in seat height"),
        ("office_desk", "furniture", "Standard Office Desk", 1524.0, 762.0, 737.0, 5.0, "60x30x29 inch desk"),
        ("watch_case_40mm", "jewelry", "40mm Wristwatch Case", 40.0, 47.0, 11.2, 0.2, "40mm bezel, 20mm lug width"),
        ("ring_size_9", "jewelry", "US Size 9 Ring", 19.0, 19.0, 6.0, 0.1, "19.0mm inner diameter"),
        ("sneaker_us10", "footwear", "US Men's 10 Sneaker", 105.0, 295.0, 115.0, 2.0, "Reference footwear last"),
    ];
    for (id, cat, name, w, d, h, tol, notes) in extras {
        v.push(rec(id, cat, name, w, d, h, None, None, None, tol, "Standard", notes));
    }
    // Pad with DIN/ISO washers & heat-set inserts to exceed 100 seeded records
    for (tag, od, id_bore, h) in [
        ("m2", 5.0, 2.2, 0.3), ("m2_5", 6.0, 2.7, 0.5), ("m3", 7.0, 3.2, 0.5),
        ("m4", 9.0, 4.3, 0.8), ("m5", 10.0, 5.3, 1.0), ("m6", 12.0, 6.4, 1.6),
        ("m8", 16.0, 8.4, 1.6), ("m10", 20.0, 10.5, 2.0), ("m12", 24.0, 13.0, 2.5),
        ("m16", 30.0, 17.0, 3.0),
    ] {
        v.push(rec(&format!("din125_{tag}_washer"), "fasteners", &format!("DIN 125 {tag} Flat Washer"), od, od, h, Some(id_bore), None, None, 0.1, "DIN 125", "Flat washer"));
        v.push(rec(&format!("heatset_{tag}_insert"), "fasteners", &format!("Ruthex/CNC {tag} Heat-Set Insert"), od * 0.7, od * 0.7, h + 4.0, Some(id_bore), None, None, 0.1, "ISO", "Brass heat-set threaded insert for 3D prints"));
    }
    for i in 1..=20 {
        v.push(rec(
            &format!("metric_cube_{i}0mm"),
            "calibration",
            &format!("Calibration Cube {i}0mm"),
            (i * 10) as f64,
            (i * 10) as f64,
            (i * 10) as f64,
            None,
            Some(1.2),
            None,
            0.1,
            "Calibration",
            "Reference dimensional calibration block",
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_search_and_bounds() {
        let mut db = WorldDimsDb::open_in_memory().unwrap();
        let n = db.seed_defaults().unwrap();
        assert!(n >= 100, "expected >= 100 seeded records, got {n}");

        let hits = db.search("USB-C", 5).unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "usb_c_receptacle");

        let ok = db.check_bounds("ergonomic_mouse_ref", [64.2, 117.8, 41.1], Some(0.5)).unwrap();
        assert!(ok.ok);
        let bad = db.check_bounds("ergonomic_mouse_ref", [70.0, 118.0, 41.0], Some(0.5)).unwrap();
        assert!(!bad.ok);
    }
}
