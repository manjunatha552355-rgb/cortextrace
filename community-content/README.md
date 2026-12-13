# community-content (worked example)

Source for a community rule pack. CI for `cortextrace/community-content` runs, for every pack file:

    npm run pack:tool -- validate community-content/example-pack/pack.json

A submission needs passing positive and negative examples, a declared licence (Apache-2.0 or DRL-1.1) and two maintainer approvals (repository branch protection). Maintainers sign releases with `pack:tool sign` and publish a signed index. See docs/MARKETPLACE.md.
