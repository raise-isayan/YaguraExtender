package yagura.view;

import java.awt.BorderLayout;
import java.awt.Dimension;
import javax.swing.JPanel;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import org.junit.jupiter.api.Test;

public class NorthStackPanelTest {

    private static JPanel createPanel(int height) {
        JPanel panel = new JPanel();
        panel.setPreferredSize(new Dimension(100, height));
        return panel;
    }

    @Test
    public void testStackUnderExistingHeader() {
        JPanel content = new JPanel(new BorderLayout());
        JPanel header = createPanel(37);
        JPanel toolBar = createPanel(28);
        content.add(header, BorderLayout.NORTH);

        NorthStackPanel.install(content, toolBar);
        NorthStackPanel.install(content, toolBar);

        assertEquals(1, content.getComponentCount());
        content.setSize(500, 300);
        content.doLayout();
        content.getComponent(0).doLayout();
        assertEquals(65, content.getComponent(0).getHeight());
        assertEquals(0, header.getY());
        assertEquals(37, header.getHeight());
        assertEquals(37, toolBar.getY());
        assertEquals(28, toolBar.getHeight());

        NorthStackPanel.uninstall(content, toolBar);
        NorthStackPanel.uninstall(content, toolBar);

        assertEquals(1, content.getComponentCount());
        assertSame(header, ((BorderLayout) content.getLayout()).getLayoutComponent(BorderLayout.NORTH));
        assertNull(toolBar.getParent());
    }

    @Test
    public void testWithoutHeader() {
        JPanel content = new JPanel(new BorderLayout());
        JPanel toolBar = createPanel(28);

        NorthStackPanel.install(content, toolBar);
        assertSame(toolBar, ((BorderLayout) content.getLayout()).getLayoutComponent(BorderLayout.NORTH));

        NorthStackPanel.uninstall(content, toolBar);
        assertEquals(0, content.getComponentCount());
    }

}
