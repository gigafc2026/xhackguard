"""File upload forms and a ready curl."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import slug


class UploadForms(PocPlugin):
    id = "poc.upload_forms"
    name = "Upload forms"
    description = "Finds multipart forms and emits an upload curl."
    version = "1.0.1"
    order = 120
    needs = ("forms",)

    def run(self, ctx: PocContext) -> None:
        for endpoint in ctx.endpoints():
            if not endpoint.is_form or "multipart" not in endpoint.enctype.lower():
                continue
            field = next((f for f in endpoint.form_fields
                          if f.lower() in ("file", "upload", "image", "avatar", "photo")),
                         endpoint.form_fields[0] if endpoint.form_fields else "file")
            script = (f"printf '<?php echo 7*7; ?>' > /tmp/xhg.php\n"
                      f"{ctx.curl('POST', endpoint.url)} -F '{field}=@/tmp/xhg.php;type=application/x-php'\n")
            ctx.emit(
                title="File upload endpoint",
                severity=Severity.INFO, status=Status.OBSERVED, confidence="high",
                category="poc.upload_forms", url=endpoint.url, method="POST",
                evidence=f"field: {field}, enctype: {endpoint.enctype}",
                description="A multipart upload form is reachable without login.",
                impact="If extension and content are unchecked, a PHP/JSP shell "
                       "can be placed and executed.",
                remediation="Validate extension and MIME, rename files, store outside "
                            "the web root or disable execution in the upload directory.",
                cwe="CWE-434", owasp="A04:2021", tags=["upload"],
                artifacts=[ctx.artifact(f"upload-{slug(endpoint.url)}.sh", script, True)])
