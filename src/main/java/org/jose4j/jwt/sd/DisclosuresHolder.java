package org.jose4j.jwt.sd;

import java.util.ArrayList;
import java.util.List;

public class DisclosuresHolder
{
    List<DisclosureHolder> disclosures = new ArrayList<>();

    public void addDisclosure(List<Object> simplePath, String disclosure)
    {
        DisclosureHolder disclosureHolder = new DisclosureHolder();
        disclosureHolder.path = simplePath;
        disclosureHolder.disclosure = disclosure;
        disclosures.add(disclosureHolder);
    }


    class DisclosureHolder
    {
        List<Object> path;
        String disclosure;
    }

}
