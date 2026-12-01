# r6 → r7 전환

- NAXSI만 logtype:web_error → waf, eventfamily:web → security, opnsense_format:nginx_error → naxsi_exlog/naxsi_fmt, eventaction:http_error → waf_*로 변경됩니다. app:nginx와 기존 nginx/IP/HTTP 필드는 보존합니다.
- 기존 nginx_error 전용 조회에서 NAXSI가 제외되는 것은 의도한 분류 변경입니다. 필요 시 app:nginx AND (opnsense_format:nginx_error OR logtype:waf)로 조회하세요.
- 기존 nginxserver와 NAXSI server는 alias 표현이 다를 수 있어 naxsi_server로 별도 보존합니다. 원문 client와 다른 경우만 naxsi_srcip을 추가합니다.
- 새 NAXSI 추출 결과는 naxsi_parse_status로 구분하며 오류 시 전체 opnsense_parse_status도 partial로 표시합니다. 일반 nginx 파싱은 성공해도 NAXSI 상세가 불완전할 수 있습니다.
- r6의 로그아웃/감사 분류, srcip 통일, audit_uri/configdetail, 기존 5개 GeoIP String 저장은 유지합니다. 기존 저장 로그나 다른 소스는 변경하지 않습니다.
