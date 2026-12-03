"""
Motor de Análise e Geração de Diagramas Draw.io (Compatível com michenriksen/drawio-threatmodeling).
Manipula arquivos .drawio e .xml, descompacta modelos mxGraph, mapeia DFD e insere anotações de ameaças
seguindo o padrão EXATO de estilos e stencils da biblioteca michenriksen/drawio-threatmodeling.
"""

import base64
import html
import math
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class DiagramNode:
    id: str
    name: str
    element_type: str  # 'Process', 'Data Store', 'External Entity', 'Unknown'
    style: str
    x: float = 0.0
    y: float = 0.0
    width: float = 120.0
    height: float = 60.0
    boundary_id: Optional[str] = None
    boundary_name: Optional[str] = None


@dataclass
class DiagramFlow:
    id: str
    label: str
    source_id: str
    source_name: str
    target_id: str
    target_name: str
    style: str
    crosses_boundary: bool = False
    source_boundary: Optional[str] = None
    target_boundary: Optional[str] = None


@dataclass
class TrustBoundary:
    id: str
    name: str
    x: float
    y: float
    width: float
    height: float
    style: str


@dataclass
class DFDModel:
    nodes: Dict[str, DiagramNode] = field(default_factory=dict)
    flows: List[DiagramFlow] = field(default_factory=list)
    boundaries: Dict[str, TrustBoundary] = field(default_factory=dict)
    raw_xml: str = ""

    def summary_for_llm(self) -> str:
        """Gera uma descrição estruturada da arquitetura para análise do modelo LLM."""
        lines = []
        lines.append("## Componentes do Sistema (DFD):")

        entities = [n for n in self.nodes.values() if n.element_type == "External Entity"]
        if entities:
            lines.append("\n### Entidades Externas (Atores / Sistemas Externos):")
            for e in entities:
                b_info = f" [Fronteira: {e.boundary_name}]" if e.boundary_name else ""
                lines.append(f"- **{e.name}** (ID: {e.id}){b_info}")

        processes = [n for n in self.nodes.values() if n.element_type == "Process"]
        if processes:
            lines.append("\n### Processos (Serviços / APIs / Aplicações):")
            for p in processes:
                b_info = f" [Fronteira: {p.boundary_name}]" if p.boundary_name else ""
                lines.append(f"- **{p.name}** (ID: {p.id}){b_info}")

        stores = [n for n in self.nodes.values() if n.element_type == "Data Store"]
        if stores:
            lines.append("\n### Armazéns de Dados (Bancos / Filas / Caches):")
            for s in stores:
                b_info = f" [Fronteira: {s.boundary_name}]" if s.boundary_name else ""
                lines.append(f"- **{s.name}** (ID: {s.id}){b_info}")

        if self.boundaries:
            lines.append("\n### Fronteiras de Confiança (Trust Boundaries):")
            for b in self.boundaries.values():
                lines.append(f"- **{b.name}** (ID: {b.id})")

        if self.flows:
            lines.append("\n### Fluxos de Dados (Data Flows):")
            for f in self.flows:
                cross_msg = " ⚠️ [CRUZA FRONTEIRA DE CONFIANÇA]" if f.crosses_boundary else ""
                proto = f" [{f.label}]" if f.label else ""
                lines.append(
                    f"- De **{f.source_name}** ({f.source_boundary or 'Sem fronteira'}) "
                    f"-> Para **{f.target_name}** ({f.target_boundary or 'Sem fronteira'}){proto}{cross_msg}"
                )

        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Estilos EXATOS do michenriksen/drawio-threatmodeling (dfd.xml)
# ---------------------------------------------------------------------------
_STYLE_TABLE_CONTAINER = (
    "text;html=1;strokeColor=#c0c0c0;fillColor=#ffffff;overflow=fill;"
    "rounded=0;shadow=1;labelBackgroundColor=#ffffff;fontColor=#000000;align=left;"
)

# Labels oficiais michenriksen (TA01, A01, C01)
_STYLE_TA_LABEL = (
    "text;html=1;strokeColor=#b85450;fillColor=#f8cecc;"
    "align=center;verticalAlign=middle;whiteSpace=wrap;overflow=hidden;"
)
_STYLE_ASSET_LABEL = (
    "text;html=1;strokeColor=#d6b656;fillColor=#fff2cc;"
    "align=center;verticalAlign=middle;whiteSpace=wrap;overflow=hidden;"
)
_STYLE_SC_LABEL = (
    "text;html=1;strokeColor=#82b366;fillColor=#d5e8d4;"
    "align=center;verticalAlign=middle;whiteSpace=wrap;overflow=hidden;"
)

_TA_BORDER = "#b85450"
_TA_HEADER_BG = "#f8cecc"

_ASSET_BORDER = "#d6b656"
_ASSET_HEADER_BG = "#fff2cc"

_SC_BORDER = "#82b366"
_SC_HEADER_BG = "#d5e8d4"


def _estimate_table_height(rows: List[Dict], col_width_chars: int = 40) -> int:
    """Estima altura ideal da tabela HTML no Draw.io para evitar corte com overflow=fill."""
    total_lines = 0
    for row in rows:
        desc = str(row.get("description", ""))
        lines = max(1, math.ceil(len(desc) / max(1, col_width_chars)))
        total_lines += lines
    return max(90, 64 + (total_lines * 18) + (len(rows) * 10))


def _build_michenriksen_table(
    title: str,
    headers: Tuple[str, str],
    rows: List[Dict],
    border_color: str,
    header_bg: str,
) -> str:
    """Gera HTML de tabela no formato EXATO do michenriksen/drawio-threatmodeling com quebra de linha."""
    row_html = ""
    for row in rows:
        rid = html.escape(str(row.get("id", "")))
        rdesc = html.escape(str(row.get("description", "")))
        row_html += (
            f"<tr>"
            f'<td style="border: 1px solid {border_color}; padding: 4px 6px; width: 48px; white-space: nowrap; font-weight: bold; vertical-align: top;">{rid}</td>'
            f'<td style="border: 1px solid {border_color}; padding: 4px 6px; white-space: normal; word-wrap: break-word; overflow-wrap: break-word;">{rdesc}</td>'
            f"</tr>"
        )

    return (
        f'<table border="1" width="100%" style="width: 100% ; height: 100% ; table-layout: fixed ; '
        f'border-collapse: collapse ; border: 1px solid {border_color}; font-size: 11px; font-family: Helvetica;">'
        f"<tbody>"
        f'<tr style="background-color: {header_bg} ; color: #000000 ; border: 1px solid {border_color}">'
        f'<th align="center" colspan="2" style="padding: 6px;">{title}</th></tr>'
        f'<tr style="background-color: {header_bg} ; color: #000000 ; border: 1px solid {border_color}">'
        f'<th align="left" style="border: 1px solid {border_color}; padding: 4px 6px; width: 48px;">{headers[0]}</th>'
        f'<th align="left" style="border: 1px solid {border_color}; padding: 4px 6px;">{headers[1]}</th></tr>'
        f"{row_html}"
        f"</tbody></table>"
    )


def _build_stride_table(threats: list) -> str:
    """Gera HTML da tabela STRIDE alinhado ao estilo michenriksen."""
    sev_colors = {
        "Crítica": ("#990000", "#f8cecc"),
        "Alta": ("#922b21", "#fadbd8"),
        "Média": ("#7d6608", "#fff2cc"),
        "Baixa": ("#1e8449", "#d5e8d4"),
    }
    row_html = ""
    for t in threats[:10]:
        cat = html.escape(str(t.get("categoria_stride", "STRIDE")))
        comp = html.escape(str(t.get("componente", "Geral")))
        sev = html.escape(str(t.get("severidade", "Média")))
        ame = html.escape(str(t.get("ameaca", "")))
        mit = html.escape(str(t.get("mitigacao", "")))
        fg, bg = sev_colors.get(sev, ("#333333", "#ffffff"))
        row_html += (
            f"<tr>"
            f'<td style="padding:4px 6px;border:1px solid #9673a6;font-weight:bold;">{cat}</td>'
            f'<td style="padding:4px 6px;border:1px solid #9673a6;">{comp}</td>'
            f'<td style="padding:4px 6px;border:1px solid #9673a6;background:{bg};color:{fg};font-weight:bold;text-align:center;">{sev}</td>'
            f'<td style="padding:4px 6px;border:1px solid #9673a6;">{ame}</td>'
            f'<td style="padding:4px 6px;border:1px solid #9673a6;">{mit}</td>'
            f"</tr>"
        )
    return (
        '<table border="1" width="100%" style="width:100%;height:100%;border-collapse:collapse;'
        'border:1px solid #9673a6;font-size:11px;font-family:Helvetica;">'
        "<tbody>"
        '<tr style="background-color:#e1d5e7;color:#000000;border:1px solid #9673a6;">'
        '<th align="center" colspan="5" style="padding:6px;">STRIDE Threats &amp; Mitigations (Qwen 14B)</th></tr>'
        '<tr style="background-color:#e1d5e7;color:#000000;border:1px solid #9673a6;">'
        '<th align="left" style="padding:4px 6px;border:1px solid #9673a6;">STRIDE</th>'
        '<th align="left" style="padding:4px 6px;border:1px solid #9673a6;">Component</th>'
        '<th align="center" style="padding:4px 6px;border:1px solid #9673a6;">Severity</th>'
        '<th align="left" style="padding:4px 6px;border:1px solid #9673a6;">Threat</th>'
        '<th align="left" style="padding:4px 6px;border:1px solid #9673a6;">Mitigation</th>'
        "</tr>"
        + row_html
        + "</tbody></table>"
    )


def _iter_cells_with_meta(root: ET.Element) -> List[Tuple[ET.Element, str, str]]:
    """
    Retorna lista de (mxCell, cell_id, value_or_label) suportando tanto
    <mxCell id=...> direto quanto <UserObject id=... label=...><mxCell .../></UserObject>.
    """
    items: List[Tuple[ET.Element, str, str]] = []
    # Mapeia UserObject -> child mxCell para não duplicar
    userobj_cells = set()

    for uo in root.findall(".//UserObject"):
        uo_id = uo.get("id", "")
        uo_label = uo.get("label", "") or ""
        child = uo.find("mxCell")
        if child is not None:
            userobj_cells.add(child)
            cid = uo_id or child.get("id", "")
            val = uo_label or child.get("value", "") or ""
            items.append((child, cid, val))

    for cell in root.findall(".//mxCell"):
        if cell in userobj_cells:
            continue
        cid = cell.get("id", "")
        val = cell.get("value", "") or ""
        items.append((cell, cid, val))

    return items


class DrawioEngine:
    """Manipulador de diagramas Draw.io e stencils de Threat Modeling."""

    # Estilos padrão compatíveis com michenriksen/drawio-threatmodeling
    STYLE_EXTERNAL_ENTITY = "rounded=0;whiteSpace=wrap;html=1;fontStyle=1;fillColor=#dae8fc;strokeColor=#6c8ebf;"
    STYLE_PROCESS = "ellipse;whiteSpace=wrap;html=1;aspect=fixed;fontStyle=1;fillColor=#d5e8d4;strokeColor=#82b366;"
    STYLE_DATA_STORE = "shape=partialRectangle;whiteSpace=wrap;html=1;left=0;right=0;fillColor=#fff2cc;strokeColor=#d6b656;fontStyle=1;"
    STYLE_TRUST_BOUNDARY = (
        "html=1;fontColor=#FF3333;fontStyle=1;align=left;verticalAlign=top;spacing=0;"
        "labelBorderColor=none;fillColor=none;dashed=1;strokeWidth=2;strokeColor=#FF3333;"
        "spacingLeft=4;spacingTop=-3;"
    )
    STYLE_FLOW = "edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=1;endArrow=classic;strokeColor=#555555;strokeWidth=1.5;"

    @classmethod
    def decompress_xml(cls, raw_data: str) -> str:
        """Descompacta XML do Draw.io se estiver comprimido em base64/deflate."""
        raw_data = raw_data.strip()
        if not raw_data:
            return ""

        if "<mxGraphModel" in raw_data and "<diagram" not in raw_data:
            return raw_data

        try:
            root = ET.fromstring(raw_data)
            diagram_elem = root.find(".//diagram")
            if diagram_elem is not None and diagram_elem.text:
                text_content = diagram_elem.text.strip()
                if not text_content.startswith("<"):
                    decoded_bytes = base64.b64decode(text_content)
                    decompressed = zlib.decompress(decoded_bytes, -15).decode("utf-8")
                    return urllib.parse.unquote(decompressed)
                return text_content
        except Exception:
            pass

        return raw_data

    @classmethod
    def parse_file(cls, file_path: str) -> DFDModel:
        """Lê e analisa arquivo .drawio ou .xml."""
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        return cls.parse_content(content)

    @classmethod
    def _is_stencil_badge(cls, style: str, clean_val: str) -> bool:
        """Identifica labels/stencils pequenos do michenriksen (TA01, A01, C01, etc.)."""
        if any(c in style for c in ("#b85450", "#d6b656", "#82b366")) and "text;" in style:
            return True
        if re.match(r"^(TA|A|C)\d{1,3}$", clean_val.strip(), re.IGNORECASE):
            return True
        if clean_val.strip().startswith(("⚠", "⚠️")):
            return True
        return False

    @classmethod
    def parse_content(cls, content: str) -> DFDModel:
        """Analisa o conteúdo XML do Draw.io."""
        decompressed_xml = cls.decompress_xml(content)
        model = DFDModel(raw_xml=decompressed_xml)

        try:
            root = ET.fromstring(decompressed_xml)
        except Exception:
            clean_xml = f"<root_wrapper>{decompressed_xml}</root_wrapper>"
            root = ET.fromstring(clean_xml)

        cell_entries = _iter_cells_with_meta(root)

        # 1. Primeira passada: Mapear geometrias relativas, pais e fronteiras
        raw_geometries: Dict[str, Tuple[float, float, float, float]] = {}
        parents: Dict[str, str] = {}

        for cell, cid, val in cell_entries:
            if not cid:
                continue
            parent = cell.get("parent")
            if parent:
                parents[cid] = parent

            geom = cell.find("mxGeometry")
            if geom is not None and geom.get("relative") != "1":
                x = float(geom.get("x", 0))
                y = float(geom.get("y", 0))
                w = float(geom.get("width", 100))
                h = float(geom.get("height", 50))
                raw_geometries[cid] = (x, y, w, h)

        def get_abs_coords(cell_id: str) -> Tuple[float, float, float, float]:
            if cell_id not in raw_geometries:
                return (0.0, 0.0, 100.0, 50.0)
            x, y, w, h = raw_geometries[cell_id]
            curr_parent = parents.get(cell_id)
            visited = {cell_id}
            while curr_parent and curr_parent not in ("0", "1") and curr_parent not in visited:
                visited.add(curr_parent)
                if curr_parent in raw_geometries:
                    px, py, _, _ = raw_geometries[curr_parent]
                    x += px
                    y += py
                curr_parent = parents.get(curr_parent)
            return (x, y, w, h)

        # Identifica fronteiras de confiança (Trust Boundaries e Swimlanes)
        for cell, cid, val in cell_entries:
            if not cid or cid in ("0", "1") or cell.get("edge") == "1":
                continue

            style = cell.get("style", "")
            clean_val = re.sub(r"<[^>]*>", " ", val).strip()
            clean_val = re.sub(r"\s+", " ", clean_val)

            is_dashed_boundary = (
                "dashed=1" in style
                and (
                    "FF3333" in style.upper()
                    or "E53E3E" in style.upper()
                    or "C53030" in style.upper()
                    or "red" in style.lower()
                    or "fillColor=none" in style
                )
            )
            is_interface_boundary = "shape=requiredInterface" in style
            is_swimlane = "swimlane" in style and bool(clean_val)
            is_named_boundary = any(
                kw in clean_val.lower()
                for kw in ("trust boundary", "fronteira", "zona externa", "zona dmz", "rede privada", "provedor externo")
            )

            if is_dashed_boundary or is_interface_boundary or is_swimlane or is_named_boundary:
                gx, gy, gw, gh = get_abs_coords(cid)
                model.boundaries[cid] = TrustBoundary(
                    id=cid,
                    name=clean_val or f"Fronteira-{cid}",
                    x=gx,
                    y=gy,
                    width=gw,
                    height=gh,
                    style=style,
                )

        # 2. Segunda passada: Mapear Nós (Entidades, Processos, Armazéns)
        for cell, cid, val in cell_entries:
            if not cid or cid in model.boundaries or cid in ("0", "1"):
                continue

            style = cell.get("style", "")
            edge = cell.get("edge")

            # Pula tabelas informativas e rótulos
            val_lower = val.lower()
            if any(
                marker in val_lower
                for marker in (
                    "<table",
                    "threat actors",
                    "assets",
                    "security controls",
                    "atores de ameaça",
                    "ativos críticos",
                    "controles de segurança",
                    "stride",
                )
            ):
                continue

            clean_val = re.sub(r"<[^>]*>", " ", val).strip()
            clean_val = re.sub(r"\s+", " ", clean_val)
            if not clean_val:
                continue

            if cls._is_stencil_badge(style, clean_val):
                continue

            if style.startswith("text;") and not any(s in style for s in ("ellipse", "partialRectangle")):
                continue

            if edge == "1" or (cell.get("source") and cell.get("target")):
                continue

            if "swimlane" in style:
                continue

            gx, gy, gw, gh = get_abs_coords(cid)

            # Determina qual fronteira o nó pertence antes da heurística de tipo
            b_id = None
            b_name = None
            curr_p = parents.get(cid)
            visited_p = set()
            while curr_p and curr_p not in ("0", "1") and curr_p not in visited_p:
                visited_p.add(curr_p)
                if curr_p in model.boundaries:
                    b_id = curr_p
                    b_name = model.boundaries[b_id].name
                    break
                curr_p = parents.get(curr_p)

            if not b_id:
                # Contenção geométrica usando o centro do nó (escolhe a menor fronteira que o contém)
                cx_mid = gx + gw / 2
                cy_mid = gy + gh / 2
                best_area = float("inf")
                for bid, b in model.boundaries.items():
                    if b.x <= cx_mid <= b.x + b.width and b.y <= cy_mid <= b.y + b.height:
                        area = b.width * b.height
                        if area < best_area:
                            best_area = area
                            b_id = bid
                            b_name = b.name

            # Classificação por estilo (padrão michenriksen/drawio-threatmodeling)
            name_lower = clean_val.lower()
            if "ellipse" in style or "double=1" in style:
                element_type = "Process"
            elif "partialRectangle" in style or "cylinder" in style:
                element_type = "Data Store"
            elif "rounded=0" in style or "actor" in style:
                element_type = "External Entity"
            else:
                # Heurística combinando estilo + fronteira + nome
                if any(w in name_lower for w in ("db", "banco", "store", "cache", "postgres", "redis", "s3", "mysql", "mongo", "queue", "fila", "bucket", "kafka")):
                    element_type = "Data Store"
                elif any(w in name_lower for w in ("user", "usuário", "cliente", "partner", "parceiro", "browser", "externo", "adquirente", "acquirer", "bacen", "mobile app")):
                    element_type = "External Entity"
                elif b_name and any(w in b_name.lower() for w in ("externa", "internet", "provedor externo", "externo")) and "rounded=1" in style:
                    element_type = "External Entity"
                elif any(w in name_lower for w in ("api", "service", "serviço", "process", "app", "worker", "auth", "gateway", "microserviço", "backend", "server")):
                    element_type = "Process"
                else:
                    element_type = "Process"

            model.nodes[cid] = DiagramNode(
                id=cid,
                name=clean_val,
                element_type=element_type,
                style=style,
                x=gx,
                y=gy,
                width=gw,
                height=gh,
                boundary_id=b_id,
                boundary_name=b_name,
            )

        # 3. Terceira passada: Mapear Fluxos de Dados
        for cell, cid, val in cell_entries:
            edge = cell.get("edge")
            src_id = cell.get("source")
            tgt_id = cell.get("target")

            if (edge == "1" or (src_id and tgt_id)) and src_id and tgt_id:
                clean_label = re.sub(r"<[^>]*>", " ", val).strip()
                clean_label = re.sub(r"\s+", " ", clean_label)

                src_node = model.nodes.get(src_id)
                tgt_node = model.nodes.get(tgt_id)

                src_name = src_node.name if src_node else f"Elem-{src_id}"
                tgt_name = tgt_node.name if tgt_node else f"Elem-{tgt_id}"

                src_boundary = src_node.boundary_name if src_node else None
                tgt_boundary = tgt_node.boundary_name if tgt_node else None

                crosses = src_boundary != tgt_boundary

                model.flows.append(
                    DiagramFlow(
                        id=cid,
                        label=clean_label,
                        source_id=src_id,
                        source_name=src_name,
                        target_id=tgt_id,
                        target_name=tgt_name,
                        style=cell.get("style", ""),
                        crosses_boundary=crosses,
                        source_boundary=src_boundary,
                        target_boundary=tgt_boundary,
                    )
                )

        return model

    @classmethod
    def generate_dfd_xml(cls, dfd_data: dict, diagram_name: str = "ThreatModel-DFD") -> str:
        """Gera um arquivo XML completo do Draw.io a partir de especificação DFD."""
        mxfile = ET.Element("mxfile", host="Electron", version="24.0.0", type="device")
        diagram = ET.SubElement(mxfile, "diagram", id="tm-page-1", name=diagram_name)
        model = ET.SubElement(
            diagram,
            "mxGraphModel",
            dx="1400",
            dy="900",
            grid="1",
            gridSize="10",
            guides="1",
            tooltips="1",
            connect="1",
            arrows="1",
            fold="1",
            page="1",
            pageScale="1",
            pageWidth="1200",
            pageHeight="800",
            background="#FFFFFF",
        )
        root = ET.SubElement(model, "root")
        ET.SubElement(root, "mxCell", id="0")
        ET.SubElement(root, "mxCell", id="1", parent="0")

        cell_counter = 100

        # Mapeia fronteiras
        boundary_coords: Dict[str, Tuple[float, float, float, float]] = {}
        boundaries = dfd_data.get("boundaries", [])
        components = dfd_data.get("components", [])

        # Conta componentes por fronteira para dimensionar altura automaticamente
        comp_counts: Dict[str, int] = {}
        for comp in components:
            bid = comp.get("boundary_id")
            if bid:
                comp_counts[bid] = comp_counts.get(bid, 0) + 1

        bx_offset = 40
        for i, b in enumerate(boundaries):
            cell_counter += 1
            bid = b.get("id", f"b_{cell_counter}")
            bname = b.get("name", f"Fronteira {i+1}")
            cnt = max(1, comp_counts.get(bid, 2))
            bw = b.get("width", 300)
            bh = b.get("height", max(280, 70 + cnt * 130))
            bx = b.get("x", bx_offset)
            by = b.get("y", 40)
            bx_offset = bx + bw + 40
            boundary_coords[bid] = (bx, by, bw, bh)

            b_cell = ET.SubElement(
                root,
                "mxCell",
                id=str(bid),
                value=bname,
                style=cls.STYLE_TRUST_BOUNDARY,
                vertex="1",
                parent="1",
            )
            b_geom = ET.SubElement(
                b_cell,
                "mxGeometry",
                x=str(int(bx)),
                y=str(int(by)),
                width=str(int(bw)),
                height=str(int(bh)),
            )
            b_geom.set("as", "geometry")

        # Mapeia componentes
        comp_id_map: Dict[str, str] = {}
        y_slots: Dict[str, float] = {}

        for comp in components:
            cell_counter += 1
            cid = comp.get("id", f"c_{cell_counter}")
            cname = comp.get("name", "Componente")
            ctype = comp.get("type", "Process")
            bid = comp.get("boundary_id")

            comp_id_map[cid] = str(cid)

            if ctype == "External Entity":
                style = cls.STYLE_EXTERNAL_ENTITY
                cw, ch = 140, 60
            elif ctype == "Data Store":
                style = cls.STYLE_DATA_STORE
                cw, ch = 140, 60
            else:
                style = cls.STYLE_PROCESS
                cw, ch = 90, 90

            if bid in boundary_coords:
                bx, by, bw, bh = boundary_coords[bid]
                curr_y = y_slots.get(bid, by + 50)
                cx = bx + (bw - cw) / 2
                cy = curr_y
                y_slots[bid] = curr_y + ch + 45
            else:
                cx = comp.get("x", 200)
                cy = comp.get("y", 200)

            c_cell = ET.SubElement(
                root,
                "mxCell",
                id=str(cid),
                value=cname,
                style=style,
                vertex="1",
                parent="1",
            )
            c_geom = ET.SubElement(
                c_cell,
                "mxGeometry",
                x=str(int(cx)),
                y=str(int(cy)),
                width=str(cw),
                height=str(ch),
            )
            c_geom.set("as", "geometry")

        # Mapeia fluxos
        flows = dfd_data.get("flows", [])
        for f in flows:
            cell_counter += 1
            fid = f.get("id", f"f_{cell_counter}")
            flabel = f.get("label", "")
            fsrc = comp_id_map.get(f.get("source"), str(f.get("source")))
            ftgt = comp_id_map.get(f.get("target"), str(f.get("target")))

            f_cell = ET.SubElement(
                root,
                "mxCell",
                id=str(fid),
                value=flabel,
                style=cls.STYLE_FLOW,
                edge="1",
                parent="1",
                source=fsrc,
                target=ftgt,
            )
            f_geom = ET.SubElement(f_cell, "mxGeometry", relative="1")
            f_geom.set("as", "geometry")

        return ET.tostring(mxfile, encoding="utf-8", method="xml").decode("utf-8")

    @classmethod
    def _create_label_stencil(
        cls,
        root_elem: ET.Element,
        cell_id: int,
        label_code: str,
        style: str,
        x: float,
        y: float,
        width: int = 36,
        height: int = 20,
    ) -> None:
        """Cria um stencil oficial michenriksen (<UserObject label="<b>ID</b>"><mxCell .../></UserObject>)."""
        uo = ET.SubElement(
            root_elem,
            "UserObject",
            label=f"<b>{html.escape(label_code)}</b>",
            placeholders="1",
            name="Variable",
            id=str(cell_id),
        )
        inner = ET.SubElement(
            uo,
            "mxCell",
            style=style,
            vertex="1",
            parent="1",
        )
        geom = ET.SubElement(
            inner,
            "mxGeometry",
            x=str(int(x)),
            y=str(int(y)),
            width=str(width),
            height=str(height),
        )
        geom.set("as", "geometry")

    @classmethod
    def annotate_diagram_with_threats(
        cls,
        original_xml: str,
        analysis_result: Union[Dict[str, Any], List[dict]],
    ) -> str:
        """
        Insere tabelas Threat Actors, Assets, Security Controls e STRIDE Matrix
        e labels TA01/A01/C01 no diagrama Draw.io seguindo o padrão EXATO do michenriksen/drawio-threatmodeling.
        """
        if isinstance(analysis_result, list):
            analysis_dict: Dict[str, Any] = {"matriz_de_ameacas": analysis_result}
        else:
            analysis_dict = analysis_result or {}

        threat_matrix = analysis_dict.get("matriz_de_ameacas", [])
        threat_actors = analysis_dict.get("threat_actors", [])
        assets = analysis_dict.get("assets", [])
        security_ctrls = analysis_dict.get("security_controls", [])

        decompressed = cls.decompress_xml(original_xml)
        root = ET.fromstring(decompressed)

        root_elem = root.find(".//root")
        if root_elem is None:
            return original_xml

        # ---- Mapeia geometrias absolutas para evitar deslocamento em swimlanes ----
        cell_entries = _iter_cells_with_meta(root_elem)
        raw_geometries: Dict[str, Tuple[float, float, float, float]] = {}
        parents: Dict[str, str] = {}

        max_id = 500
        for cell, cid, _ in cell_entries:
            try:
                cid_int = int(cid)
                if cid_int > max_id:
                    max_id = cid_int
            except (ValueError, TypeError):
                pass

            p = cell.get("parent")
            if p:
                parents[cid] = p

            geom = cell.find("mxGeometry")
            if geom is not None and geom.get("relative") != "1":
                try:
                    raw_geometries[cid] = (
                        float(geom.get("x", 0)),
                        float(geom.get("y", 0)),
                        float(geom.get("width", 0)),
                        float(geom.get("height", 0)),
                    )
                except (ValueError, TypeError):
                    pass

        def get_abs_box(cell_id: str) -> Optional[Tuple[float, float, float, float]]:
            if cell_id not in raw_geometries:
                return None
            x, y, w, h = raw_geometries[cell_id]
            curr_p = parents.get(cell_id)
            visited = {cell_id}
            while curr_p and curr_p not in ("0", "1") and curr_p not in visited:
                visited.add(curr_p)
                if curr_p in raw_geometries:
                    px, py, _, _ = raw_geometries[curr_p]
                    x += px
                    y += py
                curr_p = parents.get(curr_p)
            return (x, y, w, h)

        # ---- Calcula limites globais do diagrama ----
        max_y = 100.0
        min_x = float("inf")
        max_x = 1140.0

        for cid in raw_geometries:
            box = get_abs_box(cid)
            if not box:
                continue
            gx, gy, gw, gh = box
            if gy + gh > max_y:
                max_y = gy + gh
            if gx + gw > max_x:
                max_x = gx + gw
            if gx < min_x:
                min_x = gx

        if min_x == float("inf"):
            min_x = 40.0
        min_x = max(20.0, min_x)

        table_y = max_y + 45
        col_x = min_x
        top_table_heights: List[int] = []

        # ----------------------------------------------------------------
        # 1. Tabela THREAT ACTORS (esquerda)
        # ----------------------------------------------------------------
        if threat_actors:
            ta_w = 380
            ta_h = _estimate_table_height(threat_actors, col_width_chars=40)
            top_table_heights.append(ta_h)
            ta_html = _build_michenriksen_table(
                title="Threat Actors",
                headers=("ID", "Description"),
                rows=threat_actors,
                border_color=_TA_BORDER,
                header_bg=_TA_HEADER_BG,
            )
            max_id += 1
            ta_cell = ET.SubElement(
                root_elem,
                "mxCell",
                id=str(max_id),
                value=ta_html,
                style=_STYLE_TABLE_CONTAINER,
                vertex="1",
                parent="1",
            )
            ta_geom = ET.SubElement(
                ta_cell,
                "mxGeometry",
                x=str(int(col_x)),
                y=str(int(table_y)),
                width=str(ta_w),
                height=str(ta_h),
            )
            ta_geom.set("as", "geometry")
            col_x += ta_w + 20

        # ----------------------------------------------------------------
        # 2. Tabela ASSETS (meio)
        # ----------------------------------------------------------------
        if assets:
            asset_w = 420
            asset_h = _estimate_table_height(assets, col_width_chars=45)
            top_table_heights.append(asset_h)
            asset_html = _build_michenriksen_table(
                title="Assets",
                headers=("ID", "Description"),
                rows=assets,
                border_color=_ASSET_BORDER,
                header_bg=_ASSET_HEADER_BG,
            )
            max_id += 1
            asset_cell = ET.SubElement(
                root_elem,
                "mxCell",
                id=str(max_id),
                value=asset_html,
                style=_STYLE_TABLE_CONTAINER,
                vertex="1",
                parent="1",
            )
            asset_geom = ET.SubElement(
                asset_cell,
                "mxGeometry",
                x=str(int(col_x)),
                y=str(int(table_y)),
                width=str(asset_w),
                height=str(asset_h),
            )
            asset_geom.set("as", "geometry")
            col_x += asset_w + 20

        # ----------------------------------------------------------------
        # 3. Tabela SECURITY CONTROLS (direita)
        # ----------------------------------------------------------------
        if security_ctrls:
            sc_w = 430
            sc_h = _estimate_table_height(security_ctrls, col_width_chars=46)
            top_table_heights.append(sc_h)
            sc_html = _build_michenriksen_table(
                title="Security Controls",
                headers=("ID", "Description"),
                rows=security_ctrls,
                border_color=_SC_BORDER,
                header_bg=_SC_HEADER_BG,
            )
            max_id += 1
            sc_cell = ET.SubElement(
                root_elem,
                "mxCell",
                id=str(max_id),
                value=sc_html,
                style=_STYLE_TABLE_CONTAINER,
                vertex="1",
                parent="1",
            )
            sc_geom = ET.SubElement(
                sc_cell,
                "mxGeometry",
                x=str(int(col_x)),
                y=str(int(table_y)),
                width=str(sc_w),
                height=str(sc_h),
            )
            sc_geom.set("as", "geometry")
            col_x += sc_w

        # ----------------------------------------------------------------
        # 4. Tabela STRIDE Matrix (abaixo das 3 tabelas michenriksen)
        # ----------------------------------------------------------------
        if threat_matrix:
            side_tables_h = max(top_table_heights) if top_table_heights else 0
            stride_y = table_y + (side_tables_h + 25 if side_tables_h else 0)
            stride_width = max(1170.0, col_x - min_x, max_x - min_x)

            # Estima altura considerando wrapping de ameaça + mitigação
            total_lines = 0
            for t in threat_matrix[:10]:
                l1 = math.ceil(len(str(t.get("ameaca", ""))) / 42)
                l2 = math.ceil(len(str(t.get("mitigacao", ""))) / 36)
                total_lines += max(1, l1, l2)
            stride_h = max(110, 70 + (total_lines * 17) + (len(threat_matrix[:10]) * 10))

            stride_html = _build_stride_table(threat_matrix)
            max_id += 1
            stride_cell = ET.SubElement(
                root_elem,
                "mxCell",
                id=str(max_id),
                value=stride_html,
                style=_STYLE_TABLE_CONTAINER,
                vertex="1",
                parent="1",
            )
            stride_geom = ET.SubElement(
                stride_cell,
                "mxGeometry",
                x=str(int(min_x)),
                y=str(int(stride_y)),
                width=str(int(stride_width)),
                height=str(int(stride_h)),
            )
            stride_geom.set("as", "geometry")

        # ----------------------------------------------------------------
        # 5. Stencils TA01 / A01 / C01 e Badges de Ameaças nos Componentes
        # ----------------------------------------------------------------
        # Coleta componentes candidatos no diagrama
        component_boxes: List[Tuple[str, float, float, float, float]] = []
        for cell, cid, val in cell_entries:
            style = cell.get("style", "")
            if (
                "<table" in val.lower()
                or "dashed=1" in style
                or "swimlane" in style
                or cell.get("edge") == "1"
                or cid in ("0", "1")
            ):
                continue
            clean_name = re.sub(r"<[^>]*>", " ", val).strip()
            clean_name = re.sub(r"\s+", " ", clean_name).lower()
            if not clean_name or cls._is_stencil_badge(style, clean_name):
                continue
            box = get_abs_box(cid)
            if box:
                component_boxes.append((clean_name, box[0], box[1], box[2], box[3]))

        # Controla quantos badges já foram posicionados no topo/base de cada componente para evitar sobreposição
        top_slot_count: Dict[int, int] = {}
        bottom_slot_count: Dict[int, int] = {}

        def _match_comp_indices(targets: List[str], fallback_text: str = "") -> List[int]:
            matched_idxs: List[int] = []
            search_terms = [t.strip().lower() for t in targets if t and t.strip()]
            for idx, (cname, _, _, _, _) in enumerate(component_boxes):
                for term in search_terms:
                    if term in cname or cname in term:
                        if idx not in matched_idxs:
                            matched_idxs.append(idx)
                if not search_terms and fallback_text:
                    # Tenta casar palavras relevantes do nome do componente na descrição
                    tokens = [w for w in re.split(r"[\s/()&_-]+", cname) if len(w) >= 4]
                    if any(tok in fallback_text.lower() for tok in tokens):
                        if idx not in matched_idxs:
                            matched_idxs.append(idx)
            return matched_idxs

        # Insere labels TA01, A01, C01 no estilo oficial michenriksen
        stencil_groups = [
            (threat_actors, _STYLE_TA_LABEL, 38, "top"),
            (assets, _STYLE_ASSET_LABEL, 34, "bottom"),
            (security_ctrls, _STYLE_SC_LABEL, 32, "bottom"),
        ]
        for items, style_str, badge_w, placement in stencil_groups:
            for item in items:
                code = str(item.get("id", "")).strip()
                if not code:
                    continue
                targets = item.get("componentes", [])
                if isinstance(targets, str):
                    targets = [targets]
                idxs = _match_comp_indices(targets, str(item.get("description", "")))
                for comp_idx in idxs[:2]:  # No máximo 2 componentes por label para manter clareza visual
                    _, gx, gy, gw, gh = component_boxes[comp_idx]
                    if placement == "top":
                        slot = top_slot_count.get(comp_idx, 0)
                        top_slot_count[comp_idx] = slot + 1
                        bx = gx + (slot * (badge_w + 4))
                        by = gy - 12
                    else:
                        slot = bottom_slot_count.get(comp_idx, 0)
                        bottom_slot_count[comp_idx] = slot + 1
                        bx = gx + (slot * (badge_w + 4))
                        by = gy + gh - 8
                    max_id += 1
                    cls._create_label_stencil(
                        root_elem,
                        cell_id=max_id,
                        label_code=code,
                        style=style_str,
                        x=bx,
                        y=by,
                        width=badge_w,
                        height=20,
                    )

        # Badges de contagem STRIDE (canto superior direito)
        threats_by_comp: Dict[str, List[dict]] = {}
        for t in threat_matrix:
            comp_name = str(t.get("componente", "")).strip().lower()
            if comp_name:
                threats_by_comp.setdefault(comp_name, []).append(t)

        for comp_idx, (clean_name, gx, gy, gw, _) in enumerate(component_boxes):
            matched: List[dict] = []
            for comp_key, t_list in threats_by_comp.items():
                if comp_key in clean_name or clean_name in comp_key:
                    matched.extend(t_list)

            if matched:
                has_critical = any(t.get("severidade") in ("Crítica", "Alta") for t in matched)
                badge_style = (
                    "rounded=1;arcSize=50;whiteSpace=wrap;html=1;fillColor=#f8cecc;"
                    "strokeColor=#b85450;strokeWidth=1.5;fontColor=#990000;fontSize=9;fontStyle=1;"
                    "shadow=1;align=center;verticalAlign=middle;"
                    if has_critical
                    else "rounded=1;arcSize=50;whiteSpace=wrap;html=1;fillColor=#fff2cc;"
                    "strokeColor=#d6b656;strokeWidth=1.5;fontColor=#744210;fontSize=9;fontStyle=1;"
                    "shadow=1;align=center;verticalAlign=middle;"
                )
                max_id += 1
                badge_cell = ET.SubElement(
                    root_elem,
                    "mxCell",
                    id=str(max_id),
                    value=f"⚠ {len(matched)}",
                    style=badge_style,
                    vertex="1",
                    parent="1",
                )
                b_geom = ET.SubElement(
                    badge_cell,
                    "mxGeometry",
                    x=str(int(gx + gw - 24)),
                    y=str(int(gy - 12)),
                    width="36",
                    height="20",
                )
                b_geom.set("as", "geometry")

        # ---- Serializa de volta ----
        if root.tag == "mxfile":
            return ET.tostring(root, encoding="utf-8", method="xml").decode("utf-8")
        mxfile = ET.Element("mxfile", host="Electron", version="24.0.0", type="device")
        diagram = ET.SubElement(mxfile, "diagram", id="annotated-1", name="Threat-Model-Annotated")
        diagram.append(root)
        return ET.tostring(mxfile, encoding="utf-8", method="xml").decode("utf-8")
