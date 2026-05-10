# APISecTester

**OWASP API Security Top 10 2023 — Automated CLI Tester**

> 50 Cybersecurity Apps in 100 Days  
> Categoría: Purple Team (red + blue)

---

## ⚠ Aviso Legal

**Esta herramienta es para uso exclusivo en pruebas de seguridad autorizadas.**

Solo utilizar en APIs propias o en las que cuentes con permiso escrito explícito del propietario. Testear APIs de terceros sin autorización es **ilegal** y puede resultar en consecuencias penales bajo leyes como el Computer Fraud and Abuse Act (CFAA), el Convenio de Budapest sobre Ciberdelincuencia, y las legislaciones locales de cada país.

El uso de esta herramienta implica la aceptación de que el usuario es el único responsable del uso que haga de ella.

---

## Qué es

Las APIs son hoy el vector de ataque número 1 en aplicaciones modernas. El **OWASP API Security Top 10** es la referencia global de los 10 riesgos más críticos en APIs REST. La versión 2023 (la más reciente) incorpora nuevas categorías que no estaban en la lista de 2019.

**APISecTester** es una CLI Python que testea automáticamente APIs REST contra los 10 riesgos de OWASP API Security Top 10 2023. A diferencia de otras herramientas:

- **No requiere un archivo OpenAPI/Swagger** — funciona con solo la URL base y los endpoints
- **Es completamente offline** — no depende de SaaS ni cuentas externas
- **Soporta autenticación real** — Bearer JWT, API Key, Basic Auth
- **Genera reportes exportables** — JSON para CI/CD, HTML para clientes
- **Implementa el Top 10 de 2023** — no la lista desactualizada de 2019

---

## Qué hace cada check

| ID | Nombre | Severidad | Qué detecta automáticamente |
|---|---|---|---|
| API1:2023 | Broken Object Level Authorization (BOLA/IDOR) | CRITICAL | Acceso a recursos de otro usuario cambiando el ID; enumeración de IDs |
| API2:2023 | Broken Authentication | HIGH/CRITICAL | JWT alg:none, JWT sin expiración, HTTP plano, token en URL, acceso sin auth |
| API3:2023 | Broken Object Property Level Authorization | HIGH/MEDIUM | Mass assignment (campos admin aceptados), exposición de campos sensibles |
| API4:2023 | Unrestricted Resource Consumption | HIGH | Ausencia de rate limiting (15 requests, sin 429 ni headers RateLimit) |
| API5:2023 | Broken Function Level Authorization | CRITICAL/HIGH | Paths admin accesibles, métodos HTTP no restringidos (DELETE en endpoints GET) |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | MEDIUM | Flujos sensibles sin throttling (checkout, transfer, OTP) |
| API7:2023 | Server Side Request Forgery (SSRF) | CRITICAL/HIGH | SSRF por timing, SSRF confirmado (metadata cloud en response) |
| API8:2023 | Security Misconfiguration | CRITICAL/LOW | CORS mal configurado, TRACE habilitado, headers de seguridad ausentes, error disclosure |
| API9:2023 | Improper Inventory Management | HIGH/MEDIUM | Versiones legacy accesibles, documentación expuesta (swagger, redoc) |
| API10:2023 | Unsafe Consumption of APIs | HIGH/MEDIUM | Reflection de payloads, SSTI (${7*7} y {{7*7}}) |

---

## Qué NO hace (limitaciones honestas)

- **No hace fuzzing profundo** — prueba vectores específicos, no miles de payloads
- **API6 y API10 son parcialmente manuales** — la tool detecta patrones básicos; el análisis de lógica de negocio requiere conocimiento del dominio
- **SSRF sin callback server** — solo detecta por timing y respuesta directa; para SSRF blind se necesita interactsh o Burp Collaborator
- **No prueba autenticación OAuth 2.0** compleja (flows, code exchange)
- **No hace fingerprinting de frameworks** ni detección de CVEs específicas
- **No prueba GraphQL** más allá de detectar el endpoint expuesto

---

## Instalación

### Linux / Kali

```bash
chmod +x setup.sh
./setup.sh
```

O manualmente:

```bash
pip install requests rich urllib3
python apisectester.py --help
```

### Windows

Doble clic en `setup.bat`, o desde cmd:

```bat
pip install requests rich urllib3
python apisectester.py --help
```

Para escaneo interactivo: doble clic en `run.bat`.

---

## Uso rápido

### Windows (más fácil)

Doble clic en `run.bat` — el launcher interactivo pregunta todo paso a paso.

### CLI directo

```bash
# Scan básico con bearer token
python apisectester.py \
  --url https://api.target.com \
  --auth bearer \
  --token eyJhbGciOiJSUzI1NiJ9... \
  --endpoint "GET /api/users/{id}" \
  --endpoint "POST /api/users" \
  --user-id 1001 \
  --alt-user-id 1002 \
  --export html

# Solo checks específicos
python apisectester.py \
  --url https://api.target.com \
  --auth bearer --token TOKEN \
  --endpoint "GET /api/users/{id}" \
  --checks API1,API4,API8 \
  --export json

# Con API Key
python apisectester.py \
  --url https://api.corp.com \
  --auth apikey \
  --apikey-header "X-Corp-API-Key" \
  --apikey-value "corp_key_abc123" \
  --endpoint "GET /api/employees/{id}" \
  --user-id E001 --alt-user-id E002

# Con Basic Auth
python apisectester.py \
  --url https://api.target.com \
  --auth basic \
  --username admin \
  --password secret \
  --endpoint "GET /api/resources/{id}"
```

### Con archivo de config JSON

```bash
python apisectester.py --config target.json --export html
```

---

## Los 10 checks explicados

### API1:2023 — BOLA/IDOR
Verifica si un usuario puede acceder a recursos de otro usuario simplemente cambiando el ID en la URL. Requiere `--user-id` y `--alt-user-id`.

### API2:2023 — Broken Authentication
Analiza el token JWT (si aplica) buscando: algoritmo `none`, ausencia de `exp`, expiración mayor a 1 año. También verifica si la API acepta tokens en la URL y si endpoints protegidos son accesibles sin autenticación.

### API3:2023 — Object Property Level Authorization
En endpoints PUT/POST, intenta enviar campos privilegiados (`role: admin`, `is_admin: true`). En endpoints GET, busca campos sensibles en las respuestas (`password`, `secret`, `api_key`).

### API4:2023 — Rate Limiting
Envía 15 requests al mismo endpoint y analiza si alguna devuelve HTTP 429 o headers `X-RateLimit-*`. Si todas devuelven 200 sin restricciones → VULNERABLE.

### API5:2023 — Function Level Authorization
Prueba 20+ paths de administración comunes (`/admin`, `/internal`, `/management`, etc.) con las credenciales de un usuario normal. También prueba métodos HTTP peligrosos (DELETE en endpoints GET-only).

### API6:2023 — Sensitive Business Flows
Detecta endpoints con nombres de flujos sensibles (checkout, payment, transfer, OTP) y prueba si aceptan 5 requests consecutivas sin throttling.

### API7:2023 — SSRF
Busca parámetros que aceptan URLs (url, callback, webhook, redirect) y los testea con payloads apuntando a localhost y metadata de cloud. Detección por timing y por contenido de respuesta.

### API8:2023 — Security Misconfiguration
Verifica CORS (reflejo de origen arbitrario, wildcard con credenciales), método TRACE, headers de seguridad ausentes (X-Frame-Options, CSP, HSTS, X-Content-Type-Options), error disclosure en 404s, y versión del servidor expuesta.

### API9:2023 — Improper Inventory Management
Si detecta versionado en los endpoints (e.g. `/api/v2/`), prueba versiones anteriores (`/api/v1/`). También prueba 12 paths comunes de documentación (swagger, redoc, graphiql).

### API10:2023 — Unsafe Consumption of APIs
En endpoints POST/PUT, inyecta payloads en todos los campos: XSS, SQLi, path traversal, SSTI (${7*7} y {{7*7}}). Detecta reflection y evaluación de templates.

---

## Configuración avanzada (archivo JSON)

```json
{
  "target": "https://api.target.com",
  "auth": {
    "type": "bearer",
    "token": "eyJhbGciOiJSUzI1NiJ9..."
  },
  "endpoints": [
    {
      "method": "GET",
      "path": "/api/v2/users/{id}",
      "params": {"id": "1001"},
      "auth_required": true,
      "description": "User profile endpoint"
    },
    {
      "method": "POST",
      "path": "/api/v2/users",
      "body": {"username": "testuser", "email": "test@test.com"},
      "auth_required": true
    },
    {
      "method": "GET",
      "path": "/api/v2/profile",
      "auth_required": true
    }
  ],
  "user_id": "1001",
  "alt_user_id": "1002",
  "delay": 0.3,
  "checks": ["API1", "API2", "API4", "API5", "API8"]
}
```

---

## Autenticación

| Tipo | Flags | Ejemplo |
|---|---|---|
| Bearer (JWT) | `--auth bearer --token TOKEN` | `--auth bearer --token eyJhbGci...` |
| API Key | `--auth apikey --apikey-header HDR --apikey-value VAL` | `--auth apikey --apikey-header X-API-Key --apikey-value abc123` |
| Basic Auth | `--auth basic --username U --password P` | `--auth basic --username admin --password secret` |
| Sin auth | `--auth none` (default) | Tests sin autenticación |

---

## Output e interpretación

| Status | Significado |
|---|---|
| 🔴 VULNERABLE | La herramienta confirmó el problema con evidencia. Prioridad alta. |
| 🟢 SAFE | El check no encontró el problema. Puede haber falsos negativos. |
| 🟡 INDETERMINATE | No se pudo determinar automáticamente. Requiere revisión manual. |
| ○ SKIPPED | El check no pudo ejecutarse por falta de config (ej: sin user-id para API1). |
| ✗ ERROR | Falló la conexión o el request. Ver descripción para el motivo. |

**Score:** `(checks SAFE / total checks ejecutados) × 100`

| Puntaje | Grade |
|---|---|
| 90-100 | A+ |
| 80-89 | A |
| 70-79 | B |
| 60-69 | C |
| 50-59 | D |
| 0-49 | F |

---

## Export de reportes

```bash
# JSON — para parsear, CI/CD, integración con otras herramientas
python apisectester.py --config c.json --export json

# HTML — para presentar al cliente, guardar evidencia
python apisectester.py --config c.json --export html

# Ambos
python apisectester.py --config c.json --export all
```

Los reportes se guardan en `reports/apisec_{host}_{timestamp}.json|html`.

---

## Uso en CI/CD

### GitHub Actions

```yaml
- name: API Security Check
  run: |
    pip install requests rich urllib3
    python apisectester.py \
      --url ${{ vars.API_URL }} \
      --config api_security_config.json \
      --auth bearer \
      --token ${{ secrets.API_TEST_TOKEN }} \
      --checks API4,API8 \
      --no-disclaimer \
      --quiet \
      --export json
  # Exit code 1 si hay vulnerabilidades → el pipeline falla
```

### Exit codes

| Código | Significado |
|---|---|
| 0 | Sin vulnerabilidades detectadas |
| 1 | Al menos 1 hallazgo VULNERABLE |
| 2 | Error de conexión con el target |

---

## Troubleshooting

**SSL errors:** Usar `--no-verify` para certificados self-signed en ambientes de lab.

**Timeout:** Aumentar con `--timeout 30`. Si el target es lento, también aumentar `--delay 1.0`.

**Sin hallazgos:** Verificar que la URL es accesible y que los endpoints están bien formateados (`GET /api/path`). Correr con `--verbose` para ver cada request.

**Rate limiting propio triggereado:** Aumentar `--delay 1.0` para ser más respetuoso con el target.

**CORS test falla:** Si la API tiene strict CORS que bloquea el Origin header, el check puede dar SAFE aunque haya problemas. Verificar manualmente.

---

## Dependencias

```
requests>=2.31.0
rich>=13.0.0
urllib3>=2.0.0
```

Python 3.10+

---

## Licencia

MIT License — Ver `LICENSE` para detalles.

Copyright 2026 Gonzabot — 50 Cybersecurity Apps in 100 Days
