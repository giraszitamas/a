package deweb;

import org.apache.maven.model.Dependency;
import org.apache.maven.model.Model;
import org.apache.maven.model.io.xpp3.MavenXpp3Reader;

import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.utils.Settings;

import java.io.File;
import java.io.FileReader;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class PomOnlyDependencyCheck {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Használat: java -jar pom-only-depcheck-1.0.0.jar <pom.xml> <odc-data-dir>");
            System.exit(2);
        }

        File pomFile = Path.of(args[0]).toAbsolutePath().normalize().toFile();
        File dataDir = Path.of(args[1]).toAbsolutePath().normalize().toFile();

        if (!pomFile.exists()) throw new IllegalArgumentException("Nincs pom.xml: " + pomFile);
        if (!dataDir.exists()) throw new IllegalArgumentException("Nincs odc-data: " + dataDir);

        Model model = readPom(pomFile);

        Properties props = new Properties();
        if (model.getProperties() != null) props.putAll(model.getProperties());

        File m2Repo = new File(System.getProperty("user.home"), ".m2/repository");

        List<File> jars = new ArrayList<>();
        List<String> missing = new ArrayList<>();

        for (Dependency d : model.getDependencies()) {
            if ("test".equalsIgnoreCase(d.getScope())) continue;

            String groupId = d.getGroupId();
            String artifactId = d.getArtifactId();
            String version = resolveProps(d.getVersion(), props);

            // Maven nélkül: ha nincs verzió a dependency-ben, nem tudjuk feloldani (dependencyManagement kellene)
            if (isBlank(groupId) || isBlank(artifactId) || isBlank(version)) {
                missing.add(groupId + ":" + artifactId + ":" + String.valueOf(version) + " (nincs verzió / dependencyManagement)");
                continue;
            }

            // csak jar típus
            String type = isBlank(d.getType()) ? "jar" : d.getType().trim();
            if (!"jar".equalsIgnoreCase(type)) continue;

            File jar = jarPath(m2Repo, groupId, artifactId, version);
            if (jar.exists()) jars.add(jar);
            else missing.add(groupId + ":" + artifactId + ":" + version + " (nincs a .m2-ben)");
        }

        System.out.println("POM:      " + pomFile.getAbsolutePath());
        System.out.println("ODC data: " + dataDir.getAbsolutePath());
        System.out.println(".m2 repo: " + m2Repo.getAbsolutePath());
        System.out.println("Talált JAR-ok: " + jars.size());

        if (!missing.isEmpty()) {
            System.out.println("\nHiányzó elemek (" + missing.size() + "):");
            for (String s : missing) System.out.println("  - " + s);
            System.out.println("\nMegoldás: tedd be a verziót közvetlenül a dependency-be, és/vagy legyen meg a jar a ~/.m2/repository-ban.");
        }

        runOdc(jars, dataDir);
    }

    private static Model readPom(File pomFile) throws Exception {
        try (FileReader fr = new FileReader(pomFile)) {
            return new MavenXpp3Reader().read(fr);
        }
    }

    private static File jarPath(File m2Repo, String groupId, String artifactId, String version) {
        String groupPath = groupId.replace('.', File.separatorChar);
        return new File(m2Repo,
                groupPath + File.separator + artifactId + File.separator + version + File.separator +
                        artifactId + "-" + version + ".jar");
    }

    private static final Pattern PROP = Pattern.compile("\\$\\{([^}]+)}");

    private static String resolveProps(String s, Properties props) {
        if (s == null) return null;
        String out = s;
        for (int i = 0; i < 5; i++) {
            Matcher m = PROP.matcher(out);
            if (!m.find()) break;
            StringBuffer sb = new StringBuffer();
            m.reset();
            while (m.find()) {
                String key = m.group(1);
                String val = props.getProperty(key);
                if (val == null) val = m.group(0);
                m.appendReplacement(sb, Matcher.quoteReplacement(val));
            }
            m.appendTail(sb);
            out = sb.toString();
        }
        return out;
    }

    private static void runOdc(List<File> jars, File dataDir) throws Exception {
        Settings settings = new Settings();
        settings.setString("data.directory", dataDir.getAbsolutePath());
        settings.setBoolean("odc.autoupdate", false);

        try (Engine engine = new Engine(settings)) {
            for (File jar : jars) engine.scan(jar);
            engine.analyzeDependencies();

            org.owasp.dependencycheck.dependency.Dependency[] deps = engine.getDependencies();

            int vulnerable = 0;
            System.out.println("\n=== Találatok ===");
            for (org.owasp.dependencycheck.dependency.Dependency dep : deps) {
                if (dep.getVulnerabilities() == null || dep.getVulnerabilities().isEmpty()) continue;
                vulnerable++;

                System.out.println("\n" + dep.getFileName());
                dep.getVulnerabilities().forEach(v -> System.out.println("  - " + v.getName()));
            }

            System.out.println("\nVulnerable dependency-k: " + vulnerable);
            System.out.println("Összes analizált:        " + deps.length);
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
