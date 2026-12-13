//! Argus security-headers — Zig skeleton. Mirrors node buildHeaders.
const std = @import("std");
pub fn kebab(alloc: std.mem.Allocator, name: []const u8) ![]u8 {
    var out = std.ArrayList(u8).init(alloc);
    for (name) |c| {
        if (std.ascii.isUpper(c)) { try out.append('-'); try out.append(std.ascii.toLower(c)); }
        else try out.append(c);
    }
    return out.toOwnedSlice();
}
test "kebab" { const a = std.testing.allocator; const s = try kebab(a, "defaultSrc"); defer a.free(s); try std.testing.expectEqualStrings("default-src", s); }
