use core::cmp::Ordering;
use petgraph::{
    algo::Measure,
    visit::{EdgeRef, GraphBase, IntoEdges, NodeIndexable, VisitMap, Visitable},
};
use std::collections::BinaryHeap;

/// `MinScored<K, T>` holds a score `K` and a scored object `T` in
/// a pair for use with a `BinaryHeap`.
///
/// `MinScored` compares in reverse order by the score, so that we can
/// use `BinaryHeap` as a min-heap to extract the score-value pair with the
/// least score.
///
/// **Note:** `MinScored` implements a total order (`Ord`), so that it is
/// possible to use float types as scores.
#[derive(Copy, Clone, Debug)]
pub struct MinScored<K, T>(pub K, pub T);

impl<K: PartialOrd, T> PartialEq for MinScored<K, T> {
    #[inline]
    fn eq(&self, other: &MinScored<K, T>) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<K: PartialOrd, T> Eq for MinScored<K, T> {}

impl<K: PartialOrd, T> PartialOrd for MinScored<K, T> {
    #[inline]
    fn partial_cmp(&self, other: &MinScored<K, T>) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: PartialOrd, T> Ord for MinScored<K, T> {
    #[inline]
    fn cmp(&self, other: &MinScored<K, T>) -> Ordering {
        let a = &self.0;
        let b = &other.0;
        if a == b {
            Ordering::Equal
        } else if a < b {
            Ordering::Greater
        } else if a > b {
            Ordering::Less
        } else if a.ne(a) && b.ne(b) {
            // these are the NaN cases
            Ordering::Equal
        } else if a.ne(a) {
            // Order NaN less, so that it is last in the MinScore order
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortestPath<K, NodeId> {
    pub score: K,
    pub first_hop: NodeId,
    pub hops: usize,
}

/// Paths to the reachable nodes, indexed by node.
#[derive(Debug)]
pub struct ShortestPaths<G: GraphBase, K> {
    graph: G,
    paths: Vec<Option<ShortestPath<K, G::NodeId>>>,
}

impl<G: NodeIndexable, K: Copy> ShortestPaths<G, K> {
    pub fn get(&self, node: G::NodeId) -> Option<&ShortestPath<K, G::NodeId>> {
        self.paths[self.graph.to_index(node)].as_ref()
    }

    pub fn score(&self, node: G::NodeId) -> Option<K> {
        self.get(node).map(|path| path.score)
    }

    pub fn iter(&self) -> impl Iterator<Item = (G::NodeId, &ShortestPath<K, G::NodeId>)> {
        self.paths
            .iter()
            .enumerate()
            .filter_map(|(idx, path)| Some((self.graph.from_index(idx), path.as_ref()?)))
    }
}

/// Edges for which `edge_cost` returns `None` are not used.
pub fn dijkstra_with_first_hop<G, F, K>(
    graph: G,
    start: G::NodeId,
    mut edge_cost: F,
) -> ShortestPaths<G, K>
where
    G: IntoEdges + Visitable + NodeIndexable,
    F: FnMut(G::EdgeRef) -> Option<K>,
    K: Measure + Copy,
{
    let mut visited = graph.visit_map();
    let mut paths: Vec<Option<ShortestPath<K, G::NodeId>>> = vec![None; graph.node_bound()];
    let mut visit_next = BinaryHeap::new();
    let zero_score = K::default();
    paths[graph.to_index(start)] = Some(ShortestPath {
        score: zero_score,
        first_hop: start,
        hops: 0,
    });
    visit_next.push(MinScored(zero_score, start));

    while let Some(MinScored(node_score, node)) = visit_next.pop() {
        if visited.is_visited(&node) {
            continue;
        }
        let Some(node_path) = paths[graph.to_index(node)] else {
            continue;
        };
        for edge in graph.edges(node) {
            let next = edge.target();
            if visited.is_visited(&next) {
                continue;
            }
            let Some(cost) = edge_cost(edge) else {
                continue;
            };
            let next_score = node_score + cost;
            let next_path = &mut paths[graph.to_index(next)];
            if next_path.is_none_or(|path| next_score < path.score) {
                visit_next.push(MinScored(next_score, next));
                *next_path = Some(ShortestPath {
                    score: next_score,
                    // 继承前驱的 first_hop，或自己就是第一跳
                    first_hop: if node == start {
                        next
                    } else {
                        node_path.first_hop
                    },
                    hops: node_path.hops + 1,
                });
            }
        }
        visited.visit(node);
    }

    ShortestPaths { graph, paths }
}

#[cfg(test)]
mod tests {
    use super::*;
    use petgraph::graph::DiGraph;

    #[test]
    fn test_dijkstra_with_first_hop_4node() {
        let mut graph = DiGraph::<&str, u32>::new();
        let a = graph.add_node("a");
        let b = graph.add_node("b");
        let c = graph.add_node("c");
        let d = graph.add_node("d");

        graph.extend_with_edges([(a, b, 1)]);
        graph.extend_with_edges([(b, c, 1)]);
        graph.extend_with_edges([(c, d, 2)]);

        let paths = dijkstra_with_first_hop(&graph, a, |edge| Some(*edge.weight()));
        let first_hop = |node| {
            let path = paths.get(node).unwrap();
            (path.first_hop, path.hops)
        };

        assert_eq!(paths.score(b), Some(1));
        assert_eq!(paths.score(c), Some(2));
        assert_eq!(paths.score(d), Some(4));

        assert_eq!(first_hop(b), (b, 1));
        assert_eq!(first_hop(c), (b, 2));
        assert_eq!(first_hop(d), (b, 3));
    }

    #[test]
    fn test_dijkstra_with_first_hop() {
        let mut graph = DiGraph::<&str, u32>::new();
        let a = graph.add_node("a");
        let b = graph.add_node("b");
        let c = graph.add_node("c");
        let d = graph.add_node("d");
        let e = graph.add_node("e");

        graph.extend_with_edges([(a, b, 1), (a, c, 2), (b, d, 1), (c, d, 3), (d, e, 1)]);

        let paths = dijkstra_with_first_hop(&graph, a, |edge| Some(*edge.weight()));
        let first_hop = |node| {
            let path = paths.get(node).unwrap();
            (path.first_hop, path.hops)
        };

        assert_eq!(paths.score(b), Some(1));
        assert_eq!(paths.score(c), Some(2));
        assert_eq!(paths.score(d), Some(2));
        assert_eq!(paths.score(e), Some(3));

        assert_eq!(first_hop(b), (b, 1));
        assert_eq!(first_hop(c), (c, 1));
        assert_eq!(first_hop(d), (b, 2)); // d is reached via b
        assert_eq!(first_hop(e), (b, 3)); // e is reached via d
    }
}
