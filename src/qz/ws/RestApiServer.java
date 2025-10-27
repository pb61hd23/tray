package qz.ws;

import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import qz.installer.certificate.CertificateManager;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

public class RestApiServer extends AbstractHandler {
    private static final Logger log = LogManager.getLogger(RestApiServer.class);
    private final CertificateManager certManager;
    
    public RestApiServer(CertificateManager certManager) {
        this.certManager = certManager;
    }

    @Override
    public void handle(String target, Request baseRequest, HttpServletRequest request, 
                      HttpServletResponse response) throws IOException {
        
        switch(target) {
            case "/api/status":
                handleStatus(request, response);
                break;
            case "/api/print":
                handlePrint(request, response);
                break;
            default:
                response.setStatus(HttpServletResponse.SC_NOT_FOUND);
        }
        baseRequest.setHandled(true);
    }

    private void validateRequest(HttpServletRequest request) throws SecurityException {
        String signature = request.getHeader("X-Request-Signature");
        if (!certManager.verifySignature(request, signature)) {
            throw new SecurityException("Invalid request signature");
        }
    }

    private void handleStatus(HttpServletRequest request, HttpServletResponse response) 
            throws IOException {
        response.setContentType("application/json");
        response.setStatus(HttpServletResponse.SC_OK);
        response.getWriter().println("{\"status\":\"ready\"}");
    }

    private void handlePrint(HttpServletRequest request, HttpServletResponse response) 
            throws IOException {
        try {
            validateRequest(request);
            // Existing print logic here
        } catch(SecurityException e) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        }
    }
}
