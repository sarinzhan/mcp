package kg.beeline.dockermcp;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Guards /mcp: every request must carry "Authorization: Bearer <token>", where the token is the one from .env or
 * one created in the admin UI (see TokenStore). The token's name is kept on the request for the call history.
 * Registered only inside the /mcp security chain (see SecurityConfig), deliberately not as a bean,
 * so the token opens /mcp and nothing else.
 */
public class BearerTokenFilter extends OncePerRequestFilter {

    private static final Logger AUDIT = LoggerFactory.getLogger("audit");
    private static final String PREFIX = "Bearer ";
    static final String TOKEN_NAME_ATTR = BearerTokenFilter.class.getName() + ".tokenName";

    private final TokenStore tokens;

    public BearerTokenFilter(TokenStore tokens) {
        this.tokens = tokens;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, PREFIX, 0, PREFIX.length())) {
            var name = tokens.authenticate(header.substring(PREFIX.length()).strip());
            if (name.isPresent()) {
                request.setAttribute(TOKEN_NAME_ATTR, name.get());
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
