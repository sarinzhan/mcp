package kg.beeline.dockermcp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Guards /mcp: every request must carry "Authorization: Bearer <docker-mcp.auth-token>".
 * Registered only inside the /mcp security chain (see SecurityConfig), deliberately not as a bean,
 * so the token opens /mcp and nothing else.
 */
public class BearerTokenFilter extends OncePerRequestFilter {

    private static final Logger AUDIT = LoggerFactory.getLogger("audit");
    private static final String PREFIX = "Bearer ";

    private final byte[] expected;

    public BearerTokenFilter(DockerMcpProperties props) {
        this.expected = props.authToken().getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, PREFIX, 0, PREFIX.length())) {
            byte[] given = header.substring(PREFIX.length()).strip().getBytes(StandardCharsets.UTF_8);
            if (MessageDigest.isEqual(expected, given)) {
                chain.doFilter(request, response);
                return;
            }
        }
        AUDIT.warn("rejected unauthenticated MCP request from {} {} {}", request.getRemoteAddr(), request.getMethod(),
                request.getRequestURI());
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader("WWW-Authenticate", "Bearer");
    }
}
