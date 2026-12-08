.PHONY: build test e2e clean

build:
	cd web && npm run typecheck && npm test
	./gradlew test zipModule

e2e:
	docker compose -f docker/docker-compose.yml down -v
	docker compose -f docker/docker-compose.yml up -d --build
	@for i in $$(seq 1 90); do \
	  res=$$(curl -fsS http://localhost:18089/StatusPing 2>/dev/null || true); \
	  if echo "$$res" | grep -q '"state":"RUNNING"'; then echo "Gateway RUNNING"; break; fi; \
	  sleep 2; \
	done
	cd e2e && npx playwright test --reporter=list
	docker compose -f docker/docker-compose.yml down -v

clean:
	./gradlew clean
	docker compose -f docker/docker-compose.yml down -v || true
