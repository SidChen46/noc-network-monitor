from PIL import Image, ImageDraw, ImageFont
import os

def create_noc_icon():
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)]
    images = []
    
    for width, height in sizes:
        img = Image.new("RGBA", (width, height), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        
        # Scale helper
        s = width / 256.0
        
        # Background rounded rectangle
        margin = int(12 * s)
        corner_radius = int(40 * s)
        bg_box = [margin, margin, width - margin, height - margin]
        draw.rounded_rectangle(bg_box, radius=corner_radius, fill=(22, 30, 46, 255), outline=(56, 189, 248, 255), width=max(1, int(4 * s)))
        
        # Grid line accents in background
        grid_color = (42, 54, 79, 150)
        for x in range(int(40 * s), width - int(40 * s), int(44 * s)):
            draw.line([(x, margin + int(10*s)), (x, height - margin - int(10*s))], fill=grid_color, width=1)
        for y in range(int(40 * s), height - int(40 * s), int(44 * s)):
            draw.line([(margin + int(10*s), y), (width - margin - int(10*s), y)], fill=grid_color, width=1)
            
        # Network Nodes & Connections
        n1 = (int(70 * s), int(150 * s))
        n2 = (int(128 * s), int(85 * s))
        n3 = (int(186 * s), int(150 * s))
        n4 = (int(128 * s), int(180 * s))
        
        # Connection lines
        line_color = (56, 189, 248, 255)
        lw = max(1, int(3 * s))
        draw.line([n1, n2], fill=line_color, width=lw)
        draw.line([n2, n3], fill=line_color, width=lw)
        draw.line([n1, n4], fill=line_color, width=lw)
        draw.line([n3, n4], fill=line_color, width=lw)
        draw.line([n2, n4], fill=line_color, width=lw)
        
        # Pulse line (Heartbeat / Ping wave)
        pulse_points = [
            (int(45 * s), int(128 * s)),
            (int(90 * s), int(128 * s)),
            (int(105 * s), int(70 * s)),
            (int(125 * s), int(180 * s)),
            (int(145 * s), int(100 * s)),
            (int(160 * s), int(128 * s)),
            (int(210 * s), int(128 * s))
        ]
        pulse_color = (139, 92, 246, 255) # Purple accent pulse
        draw.line(pulse_points, fill=pulse_color, width=max(1, int(4 * s)))
        
        # Node Dots
        r = max(2, int(10 * s))
        for pt in [n1, n2, n3, n4]:
            draw.ellipse([pt[0]-r, pt[1]-r, pt[0]+r, pt[1]+r], fill=(56, 189, 248, 255), outline=(255, 255, 255, 255), width=max(1, int(2 * s)))
            
        # Emerald Green Online Badge Indicator (Bottom right)
        badge_r = max(2, int(14 * s))
        bx, by = int(185 * s), int(185 * s)
        draw.ellipse([bx-badge_r, by-badge_r, bx+badge_r, by+badge_r], fill=(42, 157, 143, 255), outline=(255, 255, 255, 255), width=max(1, int(2 * s)))

        images.append(img)

    # Save as ICO and PNG
    ico_path = os.path.join(os.getcwd(), "app_icon.ico")
    png_path = os.path.join(os.getcwd(), "app_icon.png")
    
    images[0].save(ico_path, format="ICO", sizes=[(im.width, im.height) for im in images])
    images[0].save(png_path, format="PNG")
    print(f"Created icon at {ico_path} and {png_path}")

if __name__ == "__main__":
    create_noc_icon()
