Feature: What an identity is, is for the best source to say, whatever was loaded last

  The bus calls every agent_id an agent, and the last source to describe an
  identity gave it its type and its source. One line on the bus hid a shadow MCP
  server and took the rotation advice from an IAM user.

  Scenario: a bus line does not rename an identity of an inventory
    Given an inventory that names a shadow MCP server, an agent or an IAM user
    When bus files that call it an agent are loaded before it, after it or both
    Then its type and source are the inventory's, and every finding about it is there
  # @test:TestALineOnTheBusDoesNotRenameAnIdentity

  Scenario: the same from the database
    Given the same sources loaded into Postgres one after another, in every order
    When the detectors read the graph back
    Then they answer as they do from the files
  # @test:TestALineOnTheBusDoesNotRenameAnIdentityOverPostgres

  Scenario: two loads at once
    Given an inventory and a bus file that name the same identities
    When both are loaded into Postgres at the same time
    Then the inventory's word stands, whichever ended last
  # @test:TestPgTwoLoadsAtOnceSettleWhoseWordItIs

  Scenario: a source corrects itself
    Given an identity a source has described
    When the same source is loaded again and describes it otherwise
    Then what it says now counts
  # @test:TestASourceMayCorrectItself

  Scenario: a database of an earlier release, and the way back
    Given a database in which a bus line has renamed an identity
    When the inventory is loaded again after the upgrade
    Then the identity is the inventory's again, and the earlier release still starts and loads
  # @test:TestPgWhoseWordAnIdentityIsAcrossReleases
