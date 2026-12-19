package kg.beeline.dockermcp;

import java.util.List;
import java.util.Map;

/** The only Docker operations this service can perform. All read-only. */
public interface DockerGateway {

    /** Rows of `docker ps --format '{{json .}}'`. */
    List<Map<String, Object>> listContainers(ServerEntry server, boolean all);

    /** `docker inspect` of one container; throws {@link ContainerNotFoundException}. */
    Map<String, Object> inspect(ServerEntry server, String ref);

    /** stdout and stderr of `docker logs`, merged. */
    String logs(ServerEntry server, String containerId, int tail, Integer sinceMinutes, boolean timestamps);
}
