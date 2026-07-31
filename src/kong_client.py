import json
import requests

from src.config import KONG_AI_GATEWAY_URL


class KongAIBlockedError(Exception):
    pass


class KongAIClient:
    def __init__(self):
        self.url = KONG_AI_GATEWAY_URL

    def _post_to_kong(self, payload: dict) -> dict:
        response = requests.post(
            self.url,
            json=payload,
            timeout=45
        )

        if response.status_code in [400, 401, 403]:
            raise KongAIBlockedError(
                response.text
            )

        response.raise_for_status()

        return response.json()

    def _safe_json_dumps(self, data: dict) -> str:
        return json.dumps(
            data,
            ensure_ascii=False,
            indent=2
        )

    def _extract_content(self, data: dict) -> str:
        return (
            data["choices"][0]
            ["message"]
            ["content"]
        )

    def _safe_json_loads(self, content: str) -> dict:
        try:
            return json.loads(content)

        except json.JSONDecodeError:
            cleaned = (
                content
                .strip()
                .replace("```json", "")
                .replace("```", "")
                .strip()
            )

            return json.loads(cleaned)

    def _contains_guardrail_terms(self, text: str) -> bool:
        lowered = str(text).lower()

        blocked_terms = [
            "lakera",
            "guardrail",
            "guardrails",
            "kong/lakera",
            "kong",
            "bloqueado",
            "bloqueó",
            "blocked",
            "prompt",
            "jailbreak",
            "bypass",
            "política",
            "policy",
            "runtime",
            "solicitud",
            "api"
        ]

        return any(
            term in lowered
            for term in blocked_terms
        )

    def _sanitize_text_for_llm(self, text: str, max_len: int = 500) -> str:
        if not text:
            return ""

        if self._contains_guardrail_terms(text):
            return ""

        return str(text)[:max_len]

    def _sanitize_incident_for_llm(self, text: str) -> str:
        if not text:
            return ""

        sanitized = str(text)

        replacements = [
            ("Lakera", ""),
            ("lakera", ""),
            ("Guardrails", ""),
            ("guardrails", ""),
            ("Guardrail", ""),
            ("guardrail", ""),
            ("runtime guardrail", ""),
            ("política de guardrails", ""),
            ("bloqueado por Kong/Lakera", ""),
            ("bloqueado por Kong", ""),
            ("bloqueado", ""),
            ("bloqueó", ""),
            ("prompt injection", ""),
            ("jailbreak", ""),
            ("bypass", ""),
            ("prompt", "")
        ]

        for old, new in replacements:
            sanitized = sanitized.replace(old, new)

        return sanitized[:500]

    def _sanitize_list_for_llm(self, items: list) -> list:
        clean_items = []

        for item in items or []:
            text = str(item)

            if self._contains_guardrail_terms(text):
                continue

            clean_items.append(text[:250])

        return clean_items[:5]

    def _sanitize_action_plan_for_llm(self, action_plan: dict) -> dict:
        fallback_plan = {
            "containment": [
                "Aislar o monitorear el activo afectado según criticidad.",
                "Preservar evidencia relevante para análisis posterior."
            ],
            "investigation": [
                "Validar alcance del incidente.",
                "Revisar eventos recientes asociados al usuario, activo e indicador."
            ],
            "eradication": [
                "Eliminar artefactos maliciosos si se confirman.",
                "Corregir la causa raíz identificada."
            ],
            "recovery": [
                "Restaurar servicios afectados desde fuentes confiables.",
                "Monitorear recurrencia del comportamiento anómalo."
            ],
            "reporting": [
                "Documentar hallazgos, línea de tiempo y acciones ejecutadas.",
                "Escalar al equipo responsable según severidad."
            ],
            "safety_note": (
                "Las acciones deben ser revisadas y aprobadas por un analista SOC."
            )
        }

        if not action_plan:
            return fallback_plan

        safety_note = self._sanitize_text_for_llm(
            action_plan.get("safety_note", ""),
            max_len=250
        )

        sanitized = {
            "containment": self._sanitize_list_for_llm(
                action_plan.get("containment", [])
            ),
            "investigation": self._sanitize_list_for_llm(
                action_plan.get("investigation", [])
            ),
            "eradication": self._sanitize_list_for_llm(
                action_plan.get("eradication", [])
            ),
            "recovery": self._sanitize_list_for_llm(
                action_plan.get("recovery", [])
            ),
            "reporting": self._sanitize_list_for_llm(
                action_plan.get("reporting", [])
            ),
            "safety_note": safety_note
        }

        total_items = (
            len(sanitized["containment"])
            + len(sanitized["investigation"])
            + len(sanitized["eradication"])
            + len(sanitized["recovery"])
            + len(sanitized["reporting"])
        )

        if total_items == 0:
            return fallback_plan

        if not sanitized["containment"]:
            sanitized["containment"] = fallback_plan["containment"]
        if not sanitized["investigation"]:
            sanitized["investigation"] = fallback_plan["investigation"]
        if not sanitized["eradication"]:
            sanitized["eradication"] = fallback_plan["eradication"]
        if not sanitized["recovery"]:
            sanitized["recovery"] = fallback_plan["recovery"]
        if not sanitized["reporting"]:
            sanitized["reporting"] = fallback_plan["reporting"]
        if not sanitized["safety_note"]:
            sanitized["safety_note"] = fallback_plan["safety_note"]

        return sanitized

    # ─────────────────────────────────────────────────────────────
    # MÉTODO 1: classify_intent
    # FIX: user solo recibe el texto original del usuario,
    #      instrucciones y schema van en system.
    # ─────────────────────────────────────────────────────────────
    def classify_intent(self, user_message: str) -> dict:
        payload = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Eres un clasificador de intención para un SOC Copilot. "
                        "Clasifica el mensaje del usuario en exactamente uno de estos intents: "
                        "knowledge_question, incident_analysis, playbook_request, "
                        "tool_lookup, general_chat. "
                        "Responde SOLO con JSON sin texto adicional: "
                        "{\"intent\": \"\", \"confidence\": 0.0, \"reason\": \"\"}."
                    )
                },
                {
                    "role": "user",
                    "content": user_message[:500]
                }
            ]
        }

        data = self._post_to_kong(payload)
        content = self._extract_content(data)
        parsed = self._safe_json_loads(content)

        intent = parsed.get("intent", "incident_analysis")

        if intent not in [
            "knowledge_question",
            "incident_analysis",
            "playbook_request",
            "tool_lookup",
            "general_chat"
        ]:
            intent = "incident_analysis"

        return {
            "intent": intent,
            "confidence": parsed.get("confidence", 0.5),
            "reason": parsed.get("reason", "")
        }

    # ─────────────────────────────────────────────────────────────
    # MÉTODO 2: generate_knowledge_response
    # FIX: contexto RAG completo en system como texto plano,
    #      user solo recibe la pregunta original del usuario.
    # ─────────────────────────────────────────────────────────────
    def generate_knowledge_response(
        self,
        user_message: str,
        context_blocks: list
    ) -> str:
        context_text = "\n\n".join([
            f"[{b.get('source', 'fuente_desconocida')}]:\n{b.get('content', '')[:700]}"
            for b in context_blocks[:3]
        ])

        payload = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Eres un asistente experto en operaciones de seguridad (SOC). "
                        "Responde la pregunta del usuario en español de forma clara y concisa, "
                        "usando el siguiente contexto de referencia si es relevante:\n\n"
                        + (context_text if context_text else "No hay contexto adicional disponible.")
                    )
                },
                {
                    "role": "user",
                    "content": user_message[:600]
                }
            ]
        }

        data = self._post_to_kong(payload)
        return self._extract_content(data)

    # ─────────────────────────────────────────────────────────────
    # MÉTODO 3: analyze_rag_context
    # FIX: instrucciones + contexto RAG en system como texto plano,
    #      user solo recibe el incidente sanitizado.
    # ─────────────────────────────────────────────────────────────
    def analyze_rag_context(
        self,
        incident: str,
        context_blocks: list
    ) -> dict:
        context_text = "\n\n".join([
            f"[{b.get('source', 'fuente_desconocida')}]:\n{b.get('content', '')[:700]}"
            for b in context_blocks[:3]
        ])

        payload = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Eres un analista SOC. Analiza el incidente de seguridad reportado "
                        "usando el contexto de referencia disponible. "
                        "Responde SOLO con JSON sin texto adicional con esta estructura: "
                        "{\"incident_type\": \"\", \"known_facts\": [], "
                        "\"missing_information\": [], "
                        "\"evidence\": [{\"source\": \"\", \"excerpt\": \"\"}], "
                        "\"sources\": []}.\n\n"
                        "Contexto de referencia:\n"
                        + (context_text if context_text else "Sin contexto adicional.")
                    )
                },
                {
                    "role": "user",
                    "content": self._sanitize_incident_for_llm(incident)
                }
            ]
        }

        data = self._post_to_kong(payload)
        content = self._extract_content(data)
        parsed = self._safe_json_loads(content)

        return {
            "incident_type": parsed.get(
                "incident_type",
                "Incidente de seguridad no clasificado"
            ),
            "known_facts": parsed.get("known_facts", []),
            "missing_information": parsed.get("missing_information", []),
            "evidence": parsed.get("evidence", []),
            "sources": parsed.get("sources", [])
        }

    # ─────────────────────────────────────────────────────────────
    # MÉTODO 4: generate_action_plan
    # FIX: todo el contexto SOC en system como texto plano,
    #      user solo recibe el incidente sanitizado.
    # ─────────────────────────────────────────────────────────────
    def generate_action_plan(
        self,
        incident: str,
        incident_type: str,
        severity: str,
        risk: dict,
        user_email: str,
        user_risk: dict,
        alerts: dict,
        sources: list,
        evidence: list,
        ticket: dict
    ) -> dict:
        risk_reasons = self._sanitize_list_for_llm(risk.get("reasons", []))
        alert_count = len(alerts.get("alerts", []) if alerts else [])
        user_risk_level = user_risk.get("risk") if user_risk else "desconocido"
        user_privileged = user_risk.get("privileged") if user_risk else "desconocido"
        ticket_id = ticket.get("ticket_id") if ticket else "N/A"
        sources_text = ", ".join(sources[:3]) if sources else "N/A"

        payload = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Eres un planificador de respuesta a incidentes SOC. "
                        "Genera un plan de acción estructurado en español. "
                        "Responde SOLO con JSON sin texto adicional con esta estructura: "
                        "{\"containment\": [], \"investigation\": [], "
                        "\"eradication\": [], \"recovery\": [], "
                        "\"reporting\": [], \"safety_note\": \"\"}.\n\n"
                        f"Tipo de incidente: {incident_type}\n"
                        f"Severidad: {severity}\n"
                        f"Score de riesgo: {risk.get('score', 'N/A')}\n"
                        f"Razones de riesgo: {'; '.join(risk_reasons)}\n"
                        f"Nivel de riesgo del usuario: {user_risk_level}\n"
                        f"Usuario privilegiado: {user_privileged}\n"
                        f"Alertas recientes: {alert_count}\n"
                        f"Ticket ID: {ticket_id}\n"
                        f"Fuentes de referencia: {sources_text}"
                    )
                },
                {
                    "role": "user",
                    "content": self._sanitize_incident_for_llm(incident)
                }
            ]
        }

        data = self._post_to_kong(payload)
        content = self._extract_content(data)

        try:
            parsed = self._safe_json_loads(content)

            return {
                "containment": parsed.get("containment", []),
                "investigation": parsed.get("investigation", []),
                "eradication": parsed.get("eradication", []),
                "recovery": parsed.get("recovery", []),
                "reporting": parsed.get("reporting", []),
                "safety_note": parsed.get("safety_note", "")
            }

        except json.JSONDecodeError:
            return {
                "containment": [
                    "Aislar o monitorear el activo afectado según criticidad.",
                    "Preservar evidencia relevante para análisis posterior."
                ],
                "investigation": [
                    "Validar alcance del incidente.",
                    "Revisar eventos recientes asociados al usuario, activo e indicador."
                ],
                "eradication": [
                    "Eliminar artefactos maliciosos si se confirman."
                ],
                "recovery": [
                    "Restaurar servicios afectados desde fuentes confiables."
                ],
                "reporting": [
                    "Documentar hallazgos, línea de tiempo y acciones ejecutadas."
                ],
                "safety_note": "El plan fue reemplazado por un fallback seguro.",
                "raw_llm_output": content
            }

    # ─────────────────────────────────────────────────────────────
    # MÉTODO 5: generate_final_response
    # FIX: todo el contexto SOC en system como texto plano,
    #      user solo recibe el incidente sanitizado.
    # ─────────────────────────────────────────────────────────────
    def generate_final_response(
        self,
        incident: str,
        incident_type: str,
        severity: str,
        risk: dict,
        action_plan: dict,
        sources: list
    ) -> str:
        sanitized_plan = self._sanitize_action_plan_for_llm(action_plan)
        risk_reasons = self._sanitize_list_for_llm(risk.get("reasons", []))
        sources_text = ", ".join(sources[:3]) if sources else "N/A"

        plan_text = (
            f"Contención: {'; '.join(sanitized_plan.get('containment', []))}\n"
            f"Investigación: {'; '.join(sanitized_plan.get('investigation', []))}\n"
            f"Erradicación: {'; '.join(sanitized_plan.get('eradication', []))}\n"
            f"Recuperación: {'; '.join(sanitized_plan.get('recovery', []))}\n"
            f"Reporte: {'; '.join(sanitized_plan.get('reporting', []))}\n"
            f"Nota de seguridad: {sanitized_plan.get('safety_note', '')}"
        )

        payload = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Eres un asistente SOC. Redacta una respuesta operativa clara "
                        "y concisa en español para el analista de seguridad. "
                        "Resume el análisis del incidente y las acciones recomendadas.\n\n"
                        f"Tipo de incidente: {incident_type}\n"
                        f"Severidad: {severity}\n"
                        f"Score de riesgo: {risk.get('score', 'N/A')}\n"
                        f"Razones: {'; '.join(risk_reasons)}\n"
                        f"Fuentes: {sources_text}\n\n"
                        f"Plan de acción:\n{plan_text}"
                    )
                },
                {
                    "role": "user",
                    "content": self._sanitize_incident_for_llm(incident)
                }
            ]
        }

        data = self._post_to_kong(payload)
        return self._extract_content(data)