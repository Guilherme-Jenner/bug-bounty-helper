"""Copia os tokens e empacota o código de design-system/ para o protótipo."""
import json, pathlib, shutil

here = pathlib.Path(__file__).resolve().parent
ds = here.parent / "design-system"
order = ["tokens.css", "theme.tailwind.css", "angular/models.ts", "angular/app.routes.ts",
         "angular/shell.component.ts", "angular/command-palette.component.ts", "angular/badges.ts",
         "angular/recon.page.ts", "angular/recon-stream.service.ts", "angular/inspector.page.ts",
         "angular/findings.page.ts", "angular/scope-editor.page.ts", "angular/scope-gate.service.ts"]
files = [[n, (ds / n).read_text(encoding="utf-8")] for n in order]
(here / "code.js").write_text("window.CODE = " + json.dumps(files, ensure_ascii=False) + ";\n", encoding="utf-8")
shutil.copy(ds / "tokens.css", here / "tokens.css")
print(len(files), "arquivos empacotados")
