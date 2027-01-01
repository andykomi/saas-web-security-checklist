# Международные источники и практики

Список источников, на которых основан чек-лист и шаблоны. Он не является
исчерпывающим и не заменяет чтение первоисточников. Версии стандартов и
законодательства меняются — проверяйте актуальность на дату применения и
фиксируйте используемую редакцию в своём проекте.

## 1. Прикладная безопасность и безопасная разработка

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) | Проверяемые требования к веб-приложению, уровни L1–L3; базис разделов 2–11 | 1–12, 18 |
| [OWASP Top 10](https://owasp.org/www-project-top-ten/) | Основные классы рисков веб-приложений и примеры мер | 4–9 |
| [OWASP API Security Top 10](https://owasp.org/www-project-api-security/) | BOLA/BFLA, расход ресурсов, небезопасный дизайн API, инвентаризация | 9 |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | Практические рецепты: аутентификация, сессии, CSRF, CSP, SSRF, загрузка файлов, OAuth, секреты | 2–11 |
| [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | Методика тестирования и негативные сценарии | 14, 17 |
| [OWASP SAMM](https://owasp.org/www-project-samm/) | Модель зрелости процессов безопасной разработки | 15, 23 |
| [CWE Top 25](https://cwe.mitre.org/top25/) | Наиболее распространённые и опасные слабости ПО | 4–9 |
| [CVSS v4.0](https://www.first.org/cvss/v4-0/) | Оценка серьёзности уязвимостей для приоритизации | 15 |
| [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (OAuth 2.0 Security Best Current Practice) | Текущие требования к OAuth 2.0: PKCE, отзыв токенов | 9 |

## 2. Идентификация, архитектура и инфраструктура

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [NIST SP 800-63B-4 (Digital Identity Guidelines)](https://pages.nist.gov/800-63-4/) | Современные требования к паролям, MFA, аутентификаторам | 2 |
| [NIST SP 800-207 (Zero Trust Architecture)](https://csrc.nist.gov/pubs/sp/800/207/final) | Принципы «не доверять по умолчанию», сегментация, сервис-сервис аутентификация | 3, 11 |
| [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) | Каталог мер контроля безопасности и приватности | 1–23 |
| [CIS Controls v8.1](https://www.cisecurity.org/controls) | Приоритизированные меры кибергигиены (IG1–IG3) | 11, 15, 23 |
| [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) | Эталонные конфигурации ОС, nginx, БД, контейнеров, облака | 11, 23 |
| [NIST SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) | Управление ключами и криптографическими материалами | 10 |
| ISO/IEC 27001:2022, ISO/IEC 27002:2022 | Система менеджмента и практики информационной безопасности | 1–23 |
| ISO/IEC 27017:2015, ISO/IEC 27018:2019 | Безопасность облачных сервисов и защита ПДн в облаке | 11, 21 |

## 3. Цепочка поставок и безопасная разработка

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [NIST SSDF (SP 800-218)](https://csrc.nist.gov/pubs/sp/800/218/final) | Практики безопасной разработки ПО (Secure Software Development Framework) | 15, 23 |
| [SLSA](https://slsa.dev/) | Уровни целостности цепочки поставок и provenance сборки | 15 |
| [CycloneDX](https://cyclonedx.org/), [SPDX](https://spdx.dev/) | Форматы SBOM | 15 |
| [Sigstore](https://www.sigstore.dev/) | Подпись и проверка артефактов, прозрачность подписей | 15 |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | Оценка гигиены и доверия к open-source зависимостям | 15 |
| [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/) | SCA-сканирование зависимостей и практика lock-файлов с хешами | 15 |
| RU: [ГОСТ Р 56939-2024 — каркас](https://github.com/andykomi/gost-56939-secure-sdlc) | Процесс и шлюз безопасной разработки по ГОСТ (отдельный проект) | 19 |

## 4. Уязвимости и реагирование на инциденты

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) | Рекомендации по реагированию на инциденты и управлению риском | 20 |
| ISO/IEC 27035 | Управление инцидентами информационной безопасности | 20 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [EPSS](https://www.epss.io/) | Приоритизация уязвимостей по реальной эксплуатации и вероятности | 15 |
| [MITRE ATT&CK](https://attack.mitre.org/) | Тактики и техники атак для модели угроз и обнаружения | 1, 20 |
| [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) | Файл `security.txt` и политика раскрытия уязвимостей | 11 |
| [NIST CSF 2.0](https://www.nist.gov/cyberframework) | Функции Govern, Identify, Protect, Detect, Respond, Recover | 1–23 |
| [NIST Privacy Framework](https://www.nist.gov/privacy-framework) | Управление рисками приватности | 21 |

## 5. Надёжность, непрерывность и почта/DNS

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [Google SRE Books](https://sre.google/books/) | SLI/SLO, error budget, перегрузка, blameless postmortem, on-call | 16, 20 |
| [AWS Well-Architected: Reliability Pillar](https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/welcome.html) | Проектирование отказоустойчивости, восстановление, изменения | 16 |
| NIST SP 800-34 Rev. 1 | Планирование непрерывности и восстановления (CP/DR) | 16 |
| ISO 22301:2019 | Система менеджмента непрерывности бизнеса | 16 |
| [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) (MTA-STS) | Защита SMTP-доставки | 12 |
| [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) (TLS-RPT) | Отчёты о TLS-доставке почты | 12 |
| RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC) | Аутентификация почтового домена | 12, 14 |
| [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505) (Null MX) | Домен, не принимающий и не отправляющий почту | 12 |

## 6. Приватность, платежи и правовые рамки

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [GDPR (Regulation (EU) 2016/679)](https://eur-lex.europa.eu/eli/reg/2016/679/oj) | Правовые основания, права субъектов, DPA, передачи, уведомление об утечке | 21 |
| [ePrivacy Directive 2002/58/EC](https://eur-lex.europa.eu/eli/dir/2002/58/oj) | Cookie, согласие, конфиденциальность электронных коммуникаций | 21 |
| [CCPA/CPRA (California)](https://cppa.ca.gov/) | Права потребителей Калифорнии, opt-out продажи/шеринга | 21 |
| [COPPA (FTC)](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-312) | Приватность детей до 13 лет | 21 |
| [PCI DSS v4.0.1](https://www.pcisecuritystandards.org/standards/pci-dss/) | Безопасность платёжных данных, минимизация области | 8, 21 |
| ISO/IEC 27701 | Расширение системы менеджмента для приватности | 21, 23 |
| AICPA SOC 2 (Trust Services Criteria) | Критерии для отчётов об услугах (Security, Availability, Confidentiality, Privacy, Processing Integrity) | 23 |
| Законодательство РФ (152-ФЗ, 156-ФЗ, 149-ФЗ, 168-ФЗ, 54-ФЗ и др.) | Российские требования; проверять с юристом | 13 |

## 7. Искусственный интеллект (если используется)

| Источник | Что даёт | Разделы чек-листа |
|---|---|---|
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | Prompt injection, утечка данных, tool abuse, excessive agency | 22 |
| [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) | Управление рисками ИИ-систем | 22 |
| [MITRE ATLAS](https://atlas.mitre.org/) | Тактики атак на ИИ-системы | 22 |

## 8. Как применять

1. Выберите применимые рамки под рынок и клиентов: например, для SaaS в ЕС —
   GDPR/ePrivacy + OWASP ASVS + CIS Controls + NIST CSF 2.0; для приёма карт —
   PCI DSS; для корпоративных продаж — ISO/IEC 27001/SOC 2 при необходимости.
2. Не заявляйте сертификацию или соответствие без независимого аудита и без
   области применения; фиксируйте, что именно проверено и кем.
3. Сопоставьте выбранные меры с разделами `CHECKLIST.md` и занесите пробелы в
   `templates/FINDINGS-REGISTER.md` с владельцем и сроком.
4. Пересматривайте список источников и версии стандартов не реже раза в год и при
   существенных изменениях законодательства или архитектуры.
