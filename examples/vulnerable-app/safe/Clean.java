// Safe Java fixture — must produce 0 findings
import javax.xml.parsers.DocumentBuilderFactory;

public class Clean {
  public void run() throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    new ProcessBuilder("ls", "-la");
  }
}
