"""
Interface de Linha de Comando (CLI) para Automação de Threat Modeling.
Uso em terminal ou pipelines CI/CD DevSecOps.
"""

import argparse
import sys
from pathlib import Path

from src.config import Config
from src.drawio_engine import DrawioEngine
from src.jira_client import JiraClient
from src.threat_analyzer import ThreatAnalyzer


def cmd_analyze(args):
    diagram_path = Path(args.diagram)
    if not diagram_path.exists():
        print(f"[Erro] Diagrama não encontrado: {diagram_path}")
        sys.exit(1)

    print(f"\n=======================================================")
    print(f"🛡️  Analisando Diagrama: {diagram_path.name}")
    print(f"🤖 Motor: Ollama ({Config.OLLAMA_MODEL}) em {Config.OLLAMA_URL}")
    print(f"=======================================================\n")

    # 1. Parse DFD
    print("1. Mapeando componentes, fronteiras de confiança e fluxos DFD...")
    dfd_model = DrawioEngine.parse_file(str(diagram_path))
    print(f"   -> {len(dfd_model.nodes)} componentes detectados")
    print(f"   -> {len(dfd_model.boundaries)} fronteiras de confiança detectadas")
    print(f"   -> {len(dfd_model.flows)} fluxos de dados mapeados")

    # 2. STRIDE Analysis
    print("\n2. Executando inferência STRIDE com Qwen 14B...")
    analyzer = ThreatAnalyzer()
    analysis = analyzer.analyze_dfd(dfd_model)

    resumo = analysis.get("resumo_executivo", "")
    threats = analysis.get("matriz_de_ameacas", [])
    stats = analysis.get("estatisticas", {})

    print(f"\n--- Resumo Executivo ---")
    print(resumo)
    print(f"\n--- Estatísticas de Risco ---")
    print(f"Total: {stats.get('total_ameacas', len(threats))} | Críticas: {stats.get('criticas', 0)} | Altas: {stats.get('altas', 0)} | Médias: {stats.get('medias', 0)} | Baixas: {stats.get('baixas', 0)}")

    print(f"\n--- Matriz de Ameaças (Top Achados) ---")
    for t in threats:
        sev = t.get("severidade", "Média")
        print(f"[{sev.upper()}] [{t.get('categoria_stride')}] {t.get('componente')}: {t.get('ameaca')}")
        print(f"    -> Mitigação: {t.get('mitigacao')}")

    # 3. Gerar Relatório Markdown
    if args.save_report or True:
        report_md = analyzer.generate_markdown_report(analysis, source_name=diagram_path.name, dfd_model=dfd_model)
        saved_file = analyzer.save_report_to_docs(report_md, filename_prefix=diagram_path.stem)
        print(f"\n💾 Relatório salvo em: {saved_file}")

    # 4. Gerar Diagrama Anotado
    if args.annotate:
        with open(diagram_path, "r", encoding="utf-8", errors="ignore") as f:
            orig_xml = f.read()
        annotated_xml = DrawioEngine.annotate_diagram_with_threats(orig_xml, analysis)
        out_annotated = Config.DIAGRAMS_DIR / f"{diagram_path.stem}_anotado.drawio"
        with open(out_annotated, "w", encoding="utf-8") as f:
            f.write(annotated_xml)
        print(f"🎨 Diagrama Draw.io anotado no padrão michenriksen salvo em: {out_annotated}")

    # 5. Sincronizar com Jira
    if args.jira_issue:
        print(f"\n3. Sincronizando com Atlassian Jira (Issue: {args.jira_issue})...")
        jira = JiraClient()
        res = jira.sync_threat_matrix_to_jira(args.jira_issue, threats, resumo)
        print(f"   -> Comentário publicado: {res.get('comment_added')}")
        print(f"   -> Sub-tarefas de segurança criadas: {res.get('subtasks_created')}")
        if args.annotate and out_annotated.exists():
            jira.attach_file(args.jira_issue, str(out_annotated))
            print(f"   -> Diagrama anotado anexado à issue!")


def cmd_from_jira(args):
    jira = JiraClient()
    print(f"Buscando história de usuário {args.issue} no Jira...")
    issue_data = jira.get_issue(args.issue)
    print(f"Título: {issue_data.get('summary')}")

    desc = f"{issue_data.get('summary')}\n\n{issue_data.get('description')}"
    analyzer = ThreatAnalyzer()

    print("\n1. Decompondo requisitos e gerando arquitetura DFD com Qwen 14B...")
    dfd_data = analyzer.generate_dfd_from_story(desc)

    out_file = Path(args.output_diagram or (Config.DIAGRAMS_DIR / f"{args.issue}_dfd.drawio"))
    dfd_xml = DrawioEngine.generate_dfd_xml(dfd_data, diagram_name=args.issue)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(dfd_xml)
    print(f"   -> Diagrama gerado em: {out_file}")

    print("\n2. Modelando ameaças STRIDE...")
    dfd_model = DrawioEngine.parse_content(dfd_xml)
    analysis = analyzer.analyze_dfd(dfd_model)

    report_md = analyzer.generate_markdown_report(analysis, source_name=args.issue, dfd_model=dfd_model)
    report_file = analyzer.save_report_to_docs(report_md, filename_prefix=args.issue)
    print(f"   -> Relatório salvo em: {report_file}")

    if args.sync_back:
        print(f"\n3. Publicando de volta no Jira ({args.issue})...")
        threats = analysis.get("matriz_de_ameacas", [])
        resumo = analysis.get("resumo_executivo", "")
        jira.sync_threat_matrix_to_jira(args.issue, threats, resumo)
        jira.attach_file(args.issue, str(out_file))
        print("   -> Sincronização concluída!")


def cmd_test(args):
    print("\n=== Teste de Conexão com Serviços ===")
    analyzer = ThreatAnalyzer()
    ok_ollama, msg_ollama = analyzer.is_ollama_available()
    print(f"Ollama: {'[OK]' if ok_ollama else '[FALHA]'} {msg_ollama}")

    jira = JiraClient()
    ok_jira, msg_jira = jira.test_connection()
    print(f"Jira:   {'[OK]' if ok_jira else '[AVISO]'} {msg_jira}")


def cmd_sample(args):
    """Executa um teste completo automático usando uma arquitetura de exemplo pré-definida."""
    sample_text = (
        "Sistema de E-Commerce com Pagamento Pix e Cartão:\n"
        "1. Entidades: Cliente Mobile/Web e Gateway de Pagamento Terceiro.\n"
        "2. Processos: API Gateway (com validação JWT), Payment Service (processamento Pix) e Order Service.\n"
        "3. Armazéns de Dados: Banco PostgreSQL (pedidos e transações) e Redis Cache (sessões e idempotência).\n"
        "4. Fronteiras de Confiança: Internet Pública, DMZ / Nuvem Pública e Rede Privada VPC.\n"
        "5. Fluxos: Cliente envia HTTPS POST /checkout para API Gateway -> API Gateway encaminha gRPC para Order Service -> Order Service aciona Payment Service -> grava no PostgreSQL."
    )

    print("\n=======================================================")
    print("🚀 Executando Teste com Arquitetura de Exemplo Pré-definida")
    print(f"🤖 Motor: Ollama ({Config.OLLAMA_MODEL})")
    print("=======================================================\n")

    analyzer = ThreatAnalyzer()
    print("1. Qwen 14B decompondo a arquitetura de exemplo em DFD...")
    dfd_data = analyzer.generate_dfd_from_story(sample_text)

    out_file = Config.DIAGRAMS_DIR / "exemplo_gerado_ecommerce.drawio"
    dfd_xml = DrawioEngine.generate_dfd_xml(dfd_data, diagram_name="E-Commerce Pix")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(dfd_xml)
    print(f"   -> Diagrama Draw.io gerado em: {out_file}")

    print("\n2. Qwen 14B analisando ameaças STRIDE na arquitetura gerada...")
    dfd_model = DrawioEngine.parse_content(dfd_xml)
    analysis = analyzer.analyze_dfd(dfd_model)

    threats = analysis.get("matriz_de_ameacas", [])
    stats = analysis.get("estatisticas", {})

    print(f"\n--- Resumo Executivo ---")
    print(analysis.get("resumo_executivo", ""))
    print(f"\n--- Estatísticas ---")
    print(f"Total: {stats.get('total_ameacas', len(threats))} | Críticas: {stats.get('criticas', 0)} | Altas: {stats.get('altas', 0)} | Médias: {stats.get('medias', 0)} | Baixas: {stats.get('baixas', 0)}")

    for t in threats[:5]:
        print(f"[{t.get('severidade', 'Média').upper()}] [{t.get('categoria_stride')}] {t.get('componente')}: {t.get('ameaca')}")

    # Salva relatório
    report_md = analyzer.generate_markdown_report(analysis, source_name="Exemplo E-Commerce", dfd_model=dfd_model)
    report_file = analyzer.save_report_to_docs(report_md, filename_prefix="exemplo_ecommerce")
    print(f"\n💾 Relatório salvo em: {report_file}")

    # Gera versão anotada
    annotated_xml = DrawioEngine.annotate_diagram_with_threats(dfd_xml, analysis)
    annotated_file = Config.DIAGRAMS_DIR / "exemplo_gerado_ecommerce_anotado.drawio"
    with open(annotated_file, "w", encoding="utf-8") as f:
        f.write(annotated_xml)
    print(f"🎨 Diagrama anotado no padrão michenriksen salvo em: {annotated_file}")

    # Simula Jira
    print("\n3. Sincronizando com Jira (Modo Simulação)...")
    jira = JiraClient()
    res = jira.sync_threat_matrix_to_jira("SEC-TEST-01", threats, analysis.get("resumo_executivo", ""))
    print(f"   -> Sub-tarefas criadas: {res.get('subtasks_created')}")
    print("\n✅ Teste de exemplo concluído com sucesso!")


def main():
    parser = argparse.ArgumentParser(description="Automação de Threat Modeling STRIDE com Ollama, Draw.io e Jira")
    subparsers = parser.add_subparsers(dest="command", help="Comando a executar")

    # analyze
    p_analyze = subparsers.add_parser("analyze", help="Analisa um arquivo .drawio existente")
    p_analyze.add_argument("--diagram", "-d", default=str(Config.DIAGRAMS_DIR / "exemplo_dfd.drawio"), help="Caminho do arquivo .drawio")
    p_analyze.add_argument("--jira-issue", "-j", help="Chave da issue no Jira para sincronizar (ex: PROJ-101)")
    p_analyze.add_argument("--annotate", "-a", action="store_true", default=True, help="Gera versão anotada com badges do .drawio")
    p_analyze.add_argument("--save-report", "-r", action="store_true", default=True, help="Salva relatório em docs/")

    # from-jira
    p_jira = subparsers.add_parser("from-jira", help="Gera DFD e modela ameaças a partir de história do Jira")
    p_jira.add_argument("--issue", "-i", required=True, help="Chave da issue no Jira (ex: PROJ-101)")
    p_jira.add_argument("--output-diagram", "-o", help="Caminho do arquivo .drawio de saída")
    p_jira.add_argument("--sync-back", "-s", action="store_true", default=True, help="Publica relatório e anexa diagrama na issue")

    # ui
    p_ui = subparsers.add_parser("ui", help="Inicia o painel Web Studio interativo")
    p_ui.add_argument("--port", "-p", type=int, default=8080, help="Porta HTTP local (padrão: 8080)")

    # test
    subparsers.add_parser("test", help="Testa conectividade com Ollama e Jira")

    # sample
    subparsers.add_parser("sample", help="Executa teste rápido completo com uma arquitetura de exemplo pronta")

    args = parser.parse_args()

    if args.command == "analyze":
        cmd_analyze(args)
    elif args.command == "from-jira":
        cmd_from_jira(args)
    elif args.command == "ui":
        from src.web_app import start_server
        start_server(args.port)
    elif args.command == "test":
        cmd_test(args)
    elif args.command == "sample":
        cmd_sample(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
