# Deterministic rate-limiter test isolation

The original full-suite cross-session test received HTTP 429 before its required 403. The same test passed alone. Middleware initializes a process-wide sliding-window limiter and keys request history by the ASGI client address. TestClient requests across otherwise independent tests share the same default address. Creating another client or entering its lifespan leaves the module-level history intact. The original probe therefore sometimes reached the rate ceiling before authorization could evaluate the request.

The pytest fixture calls the actual limiter's reset method before and after each test. Requests made within a test continue through the real middleware and share their normal request ceiling. A boundary test registers an authorized target, uses two TestClients in the same test, observes successful authorized reads and verifies an excess request returns 429. The cross-session test retains both 403 assertions. The two cases also run in reverse order to check that exhausted quota is cleared between tests. The existing dedicated quota test remains in the suite.

Production settings, thresholds, middleware, application lifespan and authorization logic retain their existing operation. [Regression results](PHASE_01_13_REGRESSION_RESULTS.md)
