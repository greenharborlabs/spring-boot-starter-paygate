package com.greenharborlabs.paygate.spring;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;
import org.springframework.http.server.PathContainer;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.ServletRequestPathUtils;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

/**
 * Registry of payment-protected endpoints. Supports both manual registration via {@link
 * #register(PaygateEndpointConfig)} and automatic scanning of {@link PaymentRequired} annotations
 * from Spring MVC handler mappings.
 *
 * <p>Path matching supports both exact paths and Spring path patterns (e.g. {@code
 * /api/items/{id}}).
 */
public class PaygateEndpointRegistry {

  private static final System.Logger log =
      System.getLogger(PaygateEndpointRegistry.class.getName());
  private static final PathPatternParser PATTERN_PARSER = new PathPatternParser();
  private static final long DEFAULT_TIMEOUT_SECONDS_FALLBACK = 3600;
  private static final int DEFAULT_MAX_VALUES_PER_CAVEAT = 50;

  private final long defaultTimeoutSeconds;
  private final int maxValuesPerCaveat;
  private final PaygateProperties.OverlapPolicy overlapPolicy;
  private final List<RegisteredEndpoint> registrations = new CopyOnWriteArrayList<>();

  /**
   * Creates a registry that resolves the {@code -1} sentinel timeout to the given default.
   *
   * @param defaultTimeoutSeconds the default credential timeout in seconds
   */
  public PaygateEndpointRegistry(long defaultTimeoutSeconds) {
    this(
        defaultTimeoutSeconds, DEFAULT_MAX_VALUES_PER_CAVEAT, PaygateProperties.OverlapPolicy.WARN);
  }

  /**
   * Creates a registry with the given timeout default and capability-list bound.
   *
   * @param defaultTimeoutSeconds the default credential timeout in seconds
   * @param maxValuesPerCaveat the maximum number of capability values in one declaration
   */
  public PaygateEndpointRegistry(long defaultTimeoutSeconds, int maxValuesPerCaveat) {
    this(defaultTimeoutSeconds, maxValuesPerCaveat, PaygateProperties.OverlapPolicy.WARN);
  }

  /** Creates a registry with the requested manual-paid/unprotected overlap policy. */
  public PaygateEndpointRegistry(
      long defaultTimeoutSeconds,
      int maxValuesPerCaveat,
      PaygateProperties.OverlapPolicy overlapPolicy) {
    if (maxValuesPerCaveat < 1) {
      throw new IllegalArgumentException("maxValuesPerCaveat must be >= 1");
    }
    this.defaultTimeoutSeconds = defaultTimeoutSeconds;
    this.maxValuesPerCaveat = maxValuesPerCaveat;
    this.overlapPolicy =
        java.util.Objects.requireNonNull(overlapPolicy, "overlapPolicy must not be null");
  }

  /** Creates a registry with the built-in default timeout of 3600 seconds. */
  public PaygateEndpointRegistry() {
    this(
        DEFAULT_TIMEOUT_SECONDS_FALLBACK,
        DEFAULT_MAX_VALUES_PER_CAVEAT,
        PaygateProperties.OverlapPolicy.WARN);
  }

  /**
   * Manually registers a protected endpoint configuration.
   *
   * @param config the endpoint configuration
   */
  public void register(PaygateEndpointConfig config) {
    config = normalizeCapabilities(config);
    var method = normalizeMethod(config.httpMethod());
    var pattern = parsePathPattern(config.pathPattern());
    var canonicalPattern = pattern.getPatternString();
    ensureNoConflictingIdentity(method, canonicalPattern, config);
    registrations.add(
        new RegisteredEndpoint(config, method, pattern, null, null, null, Integer.MAX_VALUE));
  }

  private PaygateEndpointConfig normalizeCapabilities(PaygateEndpointConfig config) {
    return CapabilityDeclarationNormalizer.normalize(config, maxValuesPerCaveat);
  }

  /**
   * Finds the L402 configuration for the given HTTP method and path. First tries exact key match,
   * then falls back to pattern matching.
   *
   * @param method the HTTP method (e.g. "GET")
   * @param path the request path (e.g. "/api/protected" or "/api/items/123")
   * @return the endpoint config, or {@code null} if the path is not protected
   */
  public PaygateEndpointConfig findConfig(String method, String path) {
    var resolved = resolve(method, path);
    return resolved == null ? null : resolved.config();
  }

  /**
   * Resolves the payment policy registered for the given HTTP method and request path.
   *
   * <p>An explicit method registration takes precedence over the wildcard method. {@code HEAD}
   * additionally falls back to {@code GET} before the wildcard method. Within each method bucket,
   * exact routes take precedence over patterns and the most specific matching Spring path pattern
   * is selected. An unresolved specificity tie fails closed.
   *
   * @param method the actual HTTP request method
   * @param path the request path
   * @return the resolved endpoint, or {@code null} if the path is not protected
   * @throws IllegalStateException if distinct matching route patterns are equally specific
   */
  public ResolvedEndpoint resolve(String method, String path) {
    var pathContainer = PathContainer.parsePath(path);
    return resolveByPath(
        normalizeMethod(method), candidate -> candidate.pattern().matches(pathContainer));
  }

  /**
   * Applies the shared method-bucket and pattern-specificity rules to the registrations accepted by
   * {@code pathFilter}. An unprotected winner does not end the search: later buckets still apply.
   */
  private ResolvedEndpoint resolveByPath(String method, Predicate<RegisteredEndpoint> pathFilter) {
    for (String bucket : policyMethodBuckets(method)) {
      var selected = selectMostSpecific(bucket, pathFilter);
      if (selected != null && selected.config() != null) {
        return toResolvedEndpoint(bucket, selected);
      }
    }
    return null;
  }

  private static List<String> policyMethodBuckets(String method) {
    return switch (method) {
      case "HEAD" -> List.of("HEAD", "GET", "*");
      case "*" -> List.of("*");
      default -> List.of(method, "*");
    };
  }

  private RegisteredEndpoint selectMostSpecific(
      String method, Predicate<RegisteredEndpoint> pathFilter) {
    var matches = new ArrayList<RegisteredEndpoint>();
    for (RegisteredEndpoint candidate : registrations) {
      if (method.equals(candidate.policyMethod()) && pathFilter.test(candidate)) {
        matches.add(candidate);
      }
    }
    if (matches.isEmpty()) {
      return null;
    }

    matches.sort(
        (left, right) ->
            PathPattern.SPECIFICITY_COMPARATOR.compare(left.pattern(), right.pattern()));
    var selected = matches.getFirst();
    if (matches.size() > 1
        && PathPattern.SPECIFICITY_COMPARATOR.compare(selected.pattern(), matches.get(1).pattern())
            == 0) {
      throw new IllegalStateException(
          "Ambiguous endpoint registrations for "
              + method
              + " "
              + selected.pattern().getPatternString()
              + " and "
              + matches.get(1).pattern().getPatternString());
    }
    return selected;
  }

  private ResolvedEndpoint toResolvedEndpoint(String method, RegisteredEndpoint registered) {
    return new ResolvedEndpoint(
        registered.config(),
        registered.pattern().getPatternString(),
        method,
        registered.mappingInfo(),
        registered.handlerMethod(),
        registered.sourceMapping(),
        registered.sourceOrder(),
        registered.pattern());
  }

  /**
   * Resolves a policy using Spring MVC's complete request-mapping matching and comparison rules.
   * This includes request parameters, headers, media types, version, and custom conditions.
   *
   * @param request the inbound servlet request
   * @return the selected endpoint, or {@code null} if no protected mapping matches
   */
  public ResolvedEndpoint resolve(HttpServletRequest request) {
    return resolve(request, ApplicationRelativeRequestResolver.resolve(request));
  }

  /**
   * Resolves a policy using the original servlet request for MVC conditions and for manual
   * registrations.
   *
   * <p>Manual registrations match the parsed application-relative dispatch path, which is what
   * Spring's {@code RouterFunction} and URL handler mappings dispatch on. They also match the
   * canonical path produced by {@link ApplicationRelativeRequestResolver}, so a trailing-slash
   * variant of a paid route stays paid.
   *
   * @param request the inbound servlet request
   * @param applicationRelativePath the canonical path from {@link
   *     ApplicationRelativeRequestResolver#resolve(HttpServletRequest)}
   */
  ResolvedEndpoint resolve(HttpServletRequest request, String applicationRelativePath) {
    // Filters can run before DispatcherServlet has cached this state. MVC's path-pattern
    // condition requires the parsed path to be present on the request.
    var requestPath = ServletRequestPathUtils.parseAndCache(request);
    var mvcMatches = new ArrayList<MvcMatch>();
    for (RegisteredEndpoint candidate : registrations) {
      var matchedInfo = candidate.matchMvcRequest(request);
      if (matchedInfo != null) {
        mvcMatches.add(new MvcMatch(candidate, matchedInfo));
      }
    }

    // MVC owns selection whenever one of its mappings matches. In particular, an unprotected
    // MVC handler must not fall through to a manually registered paid route with the same path.
    if (!mvcMatches.isEmpty()) {
      mvcMatches.sort((left, right) -> left.compareTo(right, request));
      var best = mvcMatches.getFirst();
      var selected = best.endpoint();
      if (mvcMatches.size() > 1
          && best.compareTo(mvcMatches.get(1), request) == 0
          && !java.util.Objects.equals(selected.config(), mvcMatches.get(1).endpoint().config())) {
        throw new IllegalStateException("Ambiguous payment policies for request mapping");
      }
      return selected.config() == null
          ? null
          : toResolvedEndpoint(selected.policyMethod(), selected);
    }

    // Do not match manual routes against the container URI: deployments commonly add a context
    // path or servlet mapping. Reuse the established method-bucket and specificity semantics.
    return resolveManual(
        normalizeMethod(request.getMethod()),
        List.of(
            requestPath.pathWithinApplication(), PathContainer.parsePath(applicationRelativePath)));
  }

  /**
   * Resolves only manually registered routes against the raw application-relative dispatch path,
   * without validating or canonicalizing it. MVC mappings are ignored.
   *
   * <p>This is the final enforcement lookup for handlers that are not MVC handler methods, such as
   * {@code RouterFunction} or URL-mapped handlers. A trailing-slash variant of a paid route also
   * matches, mirroring the servlet filter.
   *
   * @param request the dispatched servlet request
   * @return the paid manual route matching the dispatch path, or {@code null}
   * @throws IllegalStateException if distinct matching route patterns are equally specific
   */
  ResolvedEndpoint resolveManualRoute(HttpServletRequest request) {
    var dispatchPath = ServletRequestPathUtils.parse(request).pathWithinApplication();
    var paths = new ArrayList<PathContainer>(2);
    paths.add(dispatchPath);
    String value = dispatchPath.value();
    if (value.length() > 1 && value.endsWith("/")) {
      paths.add(PathContainer.parsePath(value.substring(0, value.length() - 1)));
    }
    return resolveManual(normalizeMethod(request.getMethod()), paths);
  }

  private ResolvedEndpoint resolveManual(String method, List<PathContainer> paths) {
    return resolveByPath(
        method,
        candidate -> candidate.mappingInfo() == null && matchesAny(candidate.pattern(), paths));
  }

  private static boolean matchesAny(PathPattern pattern, List<PathContainer> paths) {
    for (PathContainer path : paths) {
      if (pattern.matches(path)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Catalogs all handler methods and associates payment policy with those annotated with {@link
   * PaymentRequired}.
   *
   * @param handlerMapping the Spring MVC request mapping handler mapping
   */
  public void scanAnnotatedEndpoints(RequestMappingHandlerMapping handlerMapping) {
    scanAnnotatedEndpoints(handlerMapping, Integer.MAX_VALUE);
  }

  /** Scans a supported MVC mapping source, retaining its complete mapping metadata. */
  public void scanAnnotatedEndpoints(RequestMappingHandlerMapping handlerMapping, int sourceOrder) {
    for (var entry : handlerMapping.getHandlerMethods().entrySet()) {
      HandlerMethod handlerMethod = entry.getValue();
      PaymentRequired paymentRequired = handlerMethod.getMethodAnnotation(PaymentRequired.class);

      RequestMappingInfo mappingInfo = entry.getKey();
      Set<String> patterns = mappingInfo.getPatternValues();
      Set<RequestMethod> httpMethods = mappingInfo.getMethodsCondition().getMethods();

      for (String pattern : patterns) {
        PathPattern parsedPattern = patternFrom(mappingInfo, pattern);
        if (httpMethods.isEmpty()) {
          registerMappedEndpoint(
              paymentRequired == null ? null : toConfig("*", pattern, paymentRequired),
              "*",
              pattern,
              mappingInfo,
              handlerMethod,
              handlerMapping,
              sourceOrder,
              parsedPattern);
        } else {
          for (RequestMethod httpMethod : httpMethods) {
            registerMappedEndpoint(
                paymentRequired == null
                    ? null
                    : toConfig(httpMethod.name(), pattern, paymentRequired),
                httpMethod.name(),
                pattern,
                mappingInfo,
                handlerMethod,
                handlerMapping,
                sourceOrder,
                parsedPattern);
          }
        }
      }
    }
  }

  /**
   * Checks manual paid routes against framework-owned unprotected MVC mappings after all mappings
   * have been registered. Exact duplicate identities remain rejected at registration time.
   */
  public void validateManualRouteOverlaps() {
    var findings = new LinkedHashSet<RouteOverlapAnalyzer.Finding>();
    for (RegisteredEndpoint paid : registrations) {
      if (paid.config() == null || paid.mappingInfo() != null) continue;
      for (RegisteredEndpoint unprotected : registrations) {
        if (unprotected.config() != null || unprotected.mappingInfo() == null) continue;
        var finding =
            RouteOverlapAnalyzer.analyze(
                paid.policyMethod(),
                paid.pattern().getPatternString(),
                unprotected.policyMethod(),
                unprotected.pattern().getPatternString());
        if (finding != null) findings.add(finding);
      }
    }
    for (RouteOverlapAnalyzer.Finding finding : findings) {
      String message =
          "Possible paid/unprotected route overlap: "
              + finding.method()
              + " paid="
              + finding.paidPattern()
              + " unprotected="
              + finding.unprotectedPattern();
      if (overlapPolicy == PaygateProperties.OverlapPolicy.FAIL) {
        throw new IllegalStateException(message);
      }
      log.log(System.Logger.Level.WARNING, message);
    }
  }

  private void registerMappedEndpoint(
      PaygateEndpointConfig config,
      String policyMethod,
      String routePattern,
      RequestMappingInfo mappingInfo,
      HandlerMethod handlerMethod,
      HandlerMapping sourceMapping,
      int sourceOrder,
      PathPattern parsedPattern) {
    if (config != null) {
      config = normalizeCapabilities(config);
    }
    var pattern = parsedPattern == null ? parsePathPattern(routePattern) : parsedPattern;
    var method = normalizeMethod(policyMethod);
    ensureNoConflictingIdentity(method, pattern.getPatternString(), config);
    registrations.add(
        new RegisteredEndpoint(
            config, method, pattern, mappingInfo, handlerMethod, sourceMapping, sourceOrder));
  }

  private static PathPattern patternFrom(RequestMappingInfo mappingInfo, String pattern) {
    var condition = mappingInfo.getPathPatternsCondition();
    if (condition != null) {
      for (PathPattern parsedPattern : condition.getPatterns()) {
        if (parsedPattern.getPatternString().equals(pattern)) {
          return parsedPattern;
        }
      }
    }
    return null;
  }

  private void ensureNoConflictingIdentity(
      String method, String canonicalPattern, PaygateEndpointConfig config) {
    for (RegisteredEndpoint existing : registrations) {
      if (existing.policyMethod().equals(method)
          && existing.pattern().getPatternString().equals(canonicalPattern)) {
        if (!java.util.Objects.equals(existing.config(), config)) {
          throw new IllegalArgumentException(
              "Duplicate endpoint registration for " + method + " " + canonicalPattern);
        }
        if (existing.mappingInfo() == null) {
          throw new IllegalArgumentException(
              "Duplicate endpoint registration for " + method + " " + canonicalPattern);
        }
      }
    }
  }

  /** Returns an unmodifiable view of all registered endpoint configurations. */
  public Collection<PaygateEndpointConfig> getConfigs() {
    var configs =
        registrations.stream()
            .map(RegisteredEndpoint::config)
            .filter(java.util.Objects::nonNull)
            .toList();
    return Collections.unmodifiableCollection(configs);
  }

  /** Returns the number of registered endpoint configurations. */
  public int size() {
    return registrations.size();
  }

  private PaygateEndpointConfig toConfig(String method, String path, PaymentRequired annotation) {
    long timeout =
        annotation.timeoutSeconds() == -1 ? defaultTimeoutSeconds : annotation.timeoutSeconds();
    return new PaygateEndpointConfig(
        method,
        path,
        annotation.priceSats(),
        timeout,
        annotation.description(),
        annotation.pricingStrategy(),
        annotation.capability(),
        annotation.pricingStability());
  }

  private static String normalizeMethod(String method) {
    return method.toUpperCase(Locale.ROOT);
  }

  static PathPattern parsePathPattern(String pathPattern) {
    return PATTERN_PARSER.parse(pathPattern);
  }

  private record RegisteredEndpoint(
      PaygateEndpointConfig config,
      String policyMethod,
      PathPattern pattern,
      RequestMappingInfo mappingInfo,
      HandlerMethod handlerMethod,
      HandlerMapping sourceMapping,
      int sourceOrder) {

    /**
     * Returns the mapping narrowed to the conditions that match the request, or {@code null} when
     * this registration does not apply. A mapping that declares several HTTP methods or paths is
     * registered once per combination. Only the registration for the method MVC matched (for
     * example {@code GET} for an inherited {@code HEAD}) and for its best matching pattern applies,
     * so each combination enforces its own policy.
     */
    RequestMappingInfo matchMvcRequest(HttpServletRequest request) {
      if (mappingInfo == null) {
        return null;
      }
      var matched = mappingInfo.getMatchingCondition(request);
      return matched != null && ownsMethod(matched) && ownsPattern(matched) ? matched : null;
    }

    private boolean ownsMethod(RequestMappingInfo matched) {
      return "*".equals(policyMethod)
          || matched
              .getMethodsCondition()
              .getMethods()
              .contains(RequestMethod.valueOf(policyMethod));
    }

    private boolean ownsPattern(RequestMappingInfo matched) {
      // Both condition types order matched patterns best first, as MVC does when dispatching.
      var condition = matched.getPathPatternsCondition();
      String bestPattern =
          condition != null
              ? condition.getFirstPattern().getPatternString()
              : matched.getPatternValues().iterator().next();
      return pattern.getPatternString().equals(bestPattern);
    }
  }

  /**
   * A registration and its mapping narrowed to the current request. MVC ranks the narrowed
   * mappings, so ranking the declared ones could select a different handler's policy.
   */
  private record MvcMatch(RegisteredEndpoint endpoint, RequestMappingInfo matchedInfo) {

    int compareTo(MvcMatch other, HttpServletRequest request) {
      int sourceOrder = Integer.compare(endpoint.sourceOrder(), other.endpoint.sourceOrder());
      return sourceOrder != 0 ? sourceOrder : matchedInfo.compareTo(other.matchedInfo, request);
    }
  }
}
