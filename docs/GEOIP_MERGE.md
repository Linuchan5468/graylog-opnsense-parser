# GeoIP 유지

r6의 기존 IP 저장 5개 규칙은 조건·행위가 동일합니다. 새 naxsi_srcip은 차이가 있을 때만 유효성 확인 후 String으로 저장하고 ip 인덱스 매핑을 권장합니다. Resolver 실제 실행은 운영에서 확인합니다.
