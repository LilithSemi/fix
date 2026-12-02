//! Whether a local path names a git work tree that can be snapshotted.
//!
//! Nix does not copy the directory of a bare local path flakeref that sits at
//! the root of a git work tree. It snapshots the git tree, so tracked files
//! reach the store with their contents as they are on disk, and an untracked
//! build cache stays out. `git_transport.snapshotLocal` already does that
//! snapshot, so a flakeref only has to ask whether this path qualifies.
//!
//! An explicit `path:` ref keeps the plain directory copy, which is how a user
//! asks for one, and Nix answers the same way.

const std = @import("std");
const ziggit = @import("ziggit");

/// Whether a flakeref keeps the plain directory copy instead of the git tree.
///
/// An explicit `path:` ref asks for the copy and Nix gives it one. A locked
/// input needs it too, because its `narHash` pins the hash of that copy. A ref
/// of any other type has a fetcher of its own already.
pub fn keepsDirectoryCopy(ref: []const u8, type_value: []const u8, locked: bool) bool {
    if (std.mem.startsWith(u8, ref, "path:")) return true;
    if (!std.mem.eql(u8, type_value, "path")) return true;
    return locked;
}

/// True when `root` holds its own `.git`, is not bare, and its HEAD names a
/// commit. The commit is part of the question because `snapshotLocal` resolves
/// HEAD, so a repository with nothing committed stays on the directory copy.
pub fn isSnapshotableRoot(allocator: std.mem.Allocator, io: std.Io, root: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(io, root, .{}) catch return false;
    defer dir.close(io);

    // A ".git" override opens the repository at exactly this directory and
    // never one above it, so a subdirectory of a repository is not read as a
    // work tree root of its own.
    var layout = ziggit.discover(allocator, io, dir, .{ .git_dir_override = ".git" }, null) catch return false;
    var repo = ziggit.Repository.open(allocator, io, layout, .{}, null) catch {
        layout.deinit(io);
        return false;
    };
    defer repo.deinit();
    if (repo.layout.is_bare) return false;

    _ = repo.head(null) catch return false;
    return true;
}

const testing = std.testing;

const test_committer = ziggit.Committer{ .name = "Fix Test", .email = "fix@example.invalid" };
const test_commit_when: i64 = 1_700_000_000;

/// A work tree built with ziggit, so no `git` program is needed.
const Fixture = struct {
    tmp: testing.TmpDir,
    /// `realPathFileAlloc` allocates one byte past the slice for its sentinel,
    /// so the sentinel has to stay in the type for the free to match.
    root: [:0]u8,

    fn init(allocator: std.mem.Allocator) !Fixture {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
        errdefer allocator.free(root);
        try ziggit.Repository.init(allocator, testing.io, tmp.dir, .{});
        return .{ .tmp = tmp, .root = root };
    }

    fn deinit(self: *Fixture, allocator: std.mem.Allocator) void {
        allocator.free(self.root);
        self.tmp.cleanup();
        self.* = undefined;
    }

    fn write(self: *Fixture, sub_path: []const u8, data: []const u8) !void {
        if (std.fs.path.dirname(sub_path)) |parent| {
            try self.tmp.dir.createDirPath(testing.io, parent);
        }
        try self.tmp.dir.writeFile(testing.io, .{ .sub_path = sub_path, .data = data });
    }

    fn commit(self: *Fixture, allocator: std.mem.Allocator) !void {
        var diag: ?ziggit.Diagnostic = null;
        defer if (diag) |*d| d.deinit(allocator);

        var dir = try self.tmp.dir.openDir(testing.io, ".", .{ .iterate = true });
        defer dir.close(testing.io);

        var layout = try ziggit.discover(allocator, testing.io, dir, .{ .git_dir_override = ".git" }, &diag);
        var repo = ziggit.Repository.open(allocator, testing.io, layout, .{}, &diag) catch |err| {
            layout.deinit(testing.io);
            return err;
        };
        defer repo.deinit();

        var index = try ziggit.stageWorktree(allocator, testing.io, dir, &repo.odb, repo.format, .{});
        defer index.deinit();
        try ziggit.writeWorktreeIndex(index, testing.io, repo.layout.git_dir, repo.format);
        const tree_oid = try ziggit.writeTreeFromIndex(allocator, &repo.odb, index, &diag);

        const identity = test_committer.at(test_commit_when);
        const object: ziggit.Commit = .{
            .tree = tree_oid,
            .parents = &.{},
            .author = identity,
            .committer = identity,
            .extra_headers = &.{},
            .message = "fixture",
        };
        var writer: std.Io.Writer.Allocating = .init(allocator);
        defer writer.deinit();
        try object.write(&writer.writer);
        const commit_oid = try repo.odb.write(.commit, writer.writer.buffered(), &diag);

        const branch = try repo.headBranch(&diag) orelse return error.DetachedHeadUnsupported;
        defer allocator.free(branch);
        const ref_name = try std.fmt.allocPrint(allocator, "refs/heads/{s}", .{branch});
        defer allocator.free(ref_name);
        try repo.refs.update(ref_name, commit_oid, null, null, &diag);
    }

    fn join(self: *Fixture, allocator: std.mem.Allocator, sub_path: []const u8) ![]u8 {
        return std.fs.path.join(allocator, &.{ self.root, sub_path });
    }
};

// expected

test "a bare local path takes the git tree, and path: keeps the directory copy" {
    try testing.expect(!keepsDirectoryCopy("/work/project", "path", false));
    try testing.expect(keepsDirectoryCopy("path:/work/project", "path", false));
}

test "only a path ref can take the git tree" {
    for ([_][]const u8{ "git", "github", "tarball", "file", "mercurial" }) |type_value| {
        try testing.expect(keepsDirectoryCopy("/work/project", type_value, false));
    }
}

test "a locked input keeps the copy its nar hash was taken of" {
    try testing.expect(keepsDirectoryCopy("/work/project", "path", true));
}

test "a work tree root with a commit is snapshotable" {
    const allocator = testing.allocator;
    var fixture = Fixture.init(allocator) catch return error.SkipZigTest;
    defer fixture.deinit(allocator);

    try fixture.write("flake.nix", "{ outputs = _: { }; }\n");
    try fixture.commit(allocator);

    try testing.expect(isSnapshotableRoot(allocator, testing.io, fixture.root));
}

// suspicious

test "a directory in no repository is not snapshotable" {
    const allocator = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(testing.io, ".", allocator);
    defer allocator.free(root);

    try testing.expect(!isSnapshotableRoot(allocator, testing.io, root));
}

test "a repository with nothing committed is not snapshotable" {
    const allocator = testing.allocator;
    var fixture = Fixture.init(allocator) catch return error.SkipZigTest;
    defer fixture.deinit(allocator);

    try fixture.write("flake.nix", "{ outputs = _: { }; }\n");
    try testing.expect(!isSnapshotableRoot(allocator, testing.io, fixture.root));
}

test "a subdirectory of a work tree is not a work tree root" {
    const allocator = testing.allocator;
    var fixture = Fixture.init(allocator) catch return error.SkipZigTest;
    defer fixture.deinit(allocator);

    try fixture.write("sub/file.zig", "pub const c = 3;\n");
    try fixture.commit(allocator);

    const sub = try fixture.join(allocator, "sub");
    defer allocator.free(sub);
    try testing.expect(!isSnapshotableRoot(allocator, testing.io, sub));
}

test "a path that is not a directory is not snapshotable" {
    const allocator = testing.allocator;
    var fixture = Fixture.init(allocator) catch return error.SkipZigTest;
    defer fixture.deinit(allocator);

    try fixture.write("flake.nix", "{ outputs = _: { }; }\n");
    try fixture.commit(allocator);

    const file = try fixture.join(allocator, "flake.nix");
    defer allocator.free(file);
    try testing.expect(!isSnapshotableRoot(allocator, testing.io, file));
}

test "a path that does not exist is not snapshotable" {
    try testing.expect(!isSnapshotableRoot(testing.allocator, testing.io, "/nonexistent-fix-work-tree"));
}
