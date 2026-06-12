import os
from jinja2 import Environment, FileSystemLoader


def render(findings: dict, output_path: str) -> str:
    template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(template_dir), autoescape=False)
    template = env.get_template("report_template.html")
    html = template.render(findings=findings)

    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)
    return html
